//! A lost POST acknowledgement is ambiguous. Only an exact, scoped GET
//! can close the outstanding delivery. A negative check leaves it pending.
use super::{research_receipt, Value};
use std::{collections::BTreeSet, time::Duration};

pub(crate) fn scientist_label(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:/@+".contains(&b))
    })
}

// Preserve the structured receipt while indexing its declared labels for Science.
pub(super) fn attach_scientist(run: &mut Value, raw: &str) {
    run["by"] = Value::String(raw.to_owned());
    let Ok(receipt) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    if receipt["schema"] != "scientist/v1" {
        return;
    }
    for (source, field) in [
        ("model", "agent_model"),
        ("harness", "agent_harness"),
        ("mcp_client", "mcp_client"),
    ] {
        if let Some(value) = scientist_label(&receipt[source]).filter(|s| *s != "unknown") {
            run[field] = Value::String(value.to_owned());
        }
    }
}

// Go JSON can encode 7.0 as 7. Only coerce integers inside the range
// where conversion to f64 is one to one.
fn same_number(x: &Value, y: &Value) -> bool {
    if !x.is_number() || !y.is_number() {
        return false;
    }
    if x == y {
        return true;
    }
    [x, y]
        .iter()
        .all(|n| n.is_f64() || n.as_i64().is_some_and(|i| i.unsigned_abs() <= 1 << 53))
        && x.as_f64() == y.as_f64()
}

fn same_measure(a: &Value, b: &Value) -> bool {
    ["metric", "category"].iter().all(|k| a[*k] == b[*k])
        && ["value", "lo", "hi"].iter().all(|k| {
            let (x, y) = (&a[*k], &b[*k]);
            (x.is_null() && y.is_null() && *k != "value") || same_number(x, y)
        })
}

fn refs(row: &Value) -> Option<BTreeSet<&str>> {
    row["evidence_refs"]
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect()
}

fn matches(row: &Value, expected: &Value, project: &str) -> bool {
    if row["project"] != project
        || row["visibility"] != "private"
        || row["trainable"] != false
        || row["publishable"] != false
        || row["baseline"] != false
    {
        return false;
    }
    let Some(hash) = expected["facts_digest"]
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
    else {
        return false;
    };
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    for key in [
        "id",
        "benchmark",
        "split",
        "system",
        "commit",
        "questions",
        "answered",
        "when",
        "ended",
        "completion",
        "notes",
        "facts_digest",
    ] {
        if expected.get(key).is_none() || row[key] != expected[key] {
            return false;
        }
    }
    for key in [
        "by",
        "study",
        "candidate",
        "agent_model",
        "agent_harness",
        "mcp_client",
    ] {
        if ![&row[key], &expected[key]]
            .iter()
            .all(|v| v.is_null() || v.is_string())
            || row[key].as_str().unwrap_or_default() != expected[key].as_str().unwrap_or_default()
        {
            return false;
        }
    }
    let Some(want) = refs(expected) else {
        return false;
    };
    if !want.contains(expected["facts_digest"].as_str().unwrap_or_default()) {
        return false;
    }
    // Some deployments only retain facts_digest. That identifies the
    // complete evidence set only when every file has the same digest.
    match row.get("evidence_refs") {
        None if want.len() == 1 => (),
        Some(_) if refs(row).as_ref() == Some(&want) => (),
        _ => return false,
    }
    match (row["measures"].as_array(), expected["measures"].as_array()) {
        (Some(got), Some(wanted)) if got.len() == wanted.len() => {
            got.iter().zip(wanted).all(|(x, y)| same_measure(x, y))
        }
        _ => false,
    }
}

pub(super) fn read_back(
    agent: &ureq::Agent,
    cloud_api: &str,
    auth: &str,
    project: Option<&str>,
    expected: &Value,
) -> Result<(), String> {
    let scope = project.unwrap_or("default");
    let id = expected["id"].as_str().ok_or("missing run id")?;
    let mut q = agent
        .get(&format!("{cloud_api}/v1/research/runs"))
        .query("id", id)
        .query("project", scope)
        .query("limit", "2")
        .timeout(Duration::from_secs(12))
        .set("Authorization", auth);
    if let Some(p) = project {
        q = q.set("X-Project-Id", p);
    }
    let body = research_receipt(q.call().map_err(|e| format!("run readback: {e}"))?)?;
    let rows = body["data"].as_array().ok_or("missing run listing")?;
    if body["total"].as_u64() != Some(1) || rows.len() != 1 || !matches(&rows[0], expected, scope) {
        return Err("run readback does not match submitted evidence".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::research::{sha256_hex, sync_to_cloud, ArtifactDigest, LocalResearchRun};
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    fn pair() -> (Value, Value) {
        let hash = format!("sha256:{}", sha256_hex(b"test"));
        let expected = json!({
            "id":"seed001", "benchmark":"a","system":"ra","study":"s1","split":"dev",
            "questions":1,"answered":1,"commit":"hash","when":"start","ended":"stop",
            "completion":"complete","facts_digest":hash,"evidence_refs":[hash,hash],
            "notes":"report","measures":[{"metric":"tokens","category":"all","value":7.0}]
        });
        let mut row = expected.clone();
        row["project"] = json!("z");
        row["visibility"] = json!("private");
        row["trainable"] = json!(false);
        row["publishable"] = json!(false);
        row["baseline"] = json!(false);
        row["measures"][0]["value"] = json!(7);
        row["evidence_refs"] = json!([hash]);
        (row, expected)
    }

    #[test]
    fn indexes_the_scientist_independently_of_the_subject() {
        let (mut row, mut exp) = pair();
        let who = json!({
            "schema":"scientist/v1", "model":"family:small", "harness":"code-lab",
            "mcp_client":"kit@1", "trial":"t1", "reasoning_effort":"medium"
        })
        .to_string();
        attach_scientist(&mut exp, &who);
        assert_eq!(exp["agent_model"], "family:small");
        assert_eq!(exp["agent_harness"], "code-lab");
        assert_eq!(exp["mcp_client"], "kit@1");
        assert_eq!(exp["by"], who);
        assert_eq!(exp["system"], "ra");
        attach_scientist(&mut row, &who);
        assert!(matches(&row, &exp, "z"));
        for key in ["agent_model", "agent_harness", "mcp_client"] {
            let mut changed = row.clone();
            changed[key] = json!("unrelated");
            assert!(!matches(&changed, &exp, "z"));
        }
    }

    #[test]
    fn no_model_guess_for_unknown_or_legacy_attribution() {
        for raw in [
            "old-run",
            r#"{"schema":"scientist/v2","model":"future"}"#,
            r#"{"schema":"scientist/v1","model":"unknown","harness":"bad label"}"#,
            r#"{"schema":"scientist/v1","model":null}"#,
        ] {
            let mut item = json!({"system":"subject"});
            attach_scientist(&mut item, raw);
            assert_eq!(item, json!({"system":"subject","by":raw}));
        }
    }

    #[test]
    fn acknowledges_one_exact_private_match_only() {
        let (row, exp) = pair();
        assert!(matches(&row, &exp, "z"));
        assert!(!matches(&row, &exp, "other"));
        for k in [
            "visibility",
            "id",
            "benchmark",
            "system",
            "study",
            "split",
            "questions",
            "answered",
            "commit",
            "when",
            "ended",
            "completion",
            "facts_digest",
            "notes",
            "measures",
            "evidence_refs",
            "by",
            "candidate",
        ] {
            let mut d = row.clone();
            d[k] = json!("changed");
            assert!(!matches(&d, &exp, "z"), "{k}");
        }
        for k in ["baseline", "trainable", "publishable"] {
            let mut d = row.clone();
            d[k] = json!(true);
            assert!(!matches(&d, &exp, "z"), "{k}");
        }
        let mut bad = row.clone();
        bad["measures"][0]["value"] = json!(8);
        assert!(!matches(&bad, &exp, "z"));
        bad["measures"][0]["value"] = json!(7);
        bad["measures"][0]["hi"] = json!(8);
        assert!(!matches(&bad, &exp, "z"));
    }

    #[test]
    fn reject_malformed_authorship_and_rounded_counts() {
        let (mut row, mut exp) = pair();
        row["by"] = json!({"id":"another"});
        assert!(!matches(&row, &exp, "z"));
        row["by"] = json!("");
        assert!(matches(&row, &exp, "z"));
        row["measures"][0]["value"] = json!(9007199254740993u64);
        exp["measures"][0]["value"] = json!(9007199254740992.0);
        assert!(!matches(&row, &exp, "z"));
    }

    #[test]
    fn old_storage_must_be_able_to_describe_every_unique_digest() {
        let (mut row, mut exp) = pair();
        row.as_object_mut().unwrap().remove("evidence_refs");
        assert!(matches(&row, &exp, "z"));
        exp["evidence_refs"][1] = json!(format!("sha256:{}", sha256_hex(b"other")));
        assert!(!matches(&row, &exp, "z"));
        row["evidence_refs"] = exp["evidence_refs"].clone();
        assert!(matches(&row, &exp, "z"));
    }

    #[test]
    fn duplicate_blob_only_uploaded_once_then_dropped_run_reply_is_reconciled() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = format!("http://{}", server.local_addr().unwrap());
        let raw = b"local";
        let sha = sha256_hex(raw);
        let digest = format!("sha256:{sha}");
        let log = ArtifactDigest {
            path: "execution.log".into(),
            kind: "report".into(),
            sha256: sha.clone(),
            r#ref: digest.clone(),
            bytes: raw.len(),
        };
        let report = ArtifactDigest {
            path: "measurement.log".into(),
            ..log.clone()
        };
        let run: LocalResearchRun = serde_json::from_value(json!({
            "id":"receipt008","benchmark":"demo","split":"test","system":"ra",
            "workspace":".","command":"ignored","sandbox":"workspace","status":"complete",
            "completion":"complete","questions":1,"answered":1,"commit_sha":"",
            "started_at":"2026-12-19T12:00:00Z","ended_at":"2026-12-19T12:00:01Z",
            "duration_ms":1000,"measures":[{"metric":"duration_ms","value":1000.0}],
            "artifacts":[log,report],"cloud_synced":false,
        }))
        .unwrap();
        let h = std::thread::spawn(move || {
            let mut saved = Value::Null;
            for i in 0..3 {
                let (mut conn, _) = server.accept().unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut request = BufReader::new(&conn);
                let mut line = String::new();
                let mut len = 0;
                loop {
                    let mut part = String::new();
                    assert!(request.read_line(&mut part).unwrap() > 0);
                    if part == "\r\n" {
                        break;
                    }
                    if let Some(size) = part.to_lowercase().strip_prefix("content-length:") {
                        len = size.trim().parse::<usize>().unwrap();
                    }
                    line.push_str(&part);
                }
                let lower = line.to_lowercase();
                assert!(lower.contains("\r\nx-project-id: lab\r\n"));
                assert!(lower.contains("\r\nauthorization: bearer test-me\r\n"));
                let mut b = vec![0; len];
                request.read_exact(&mut b).unwrap();
                let reply = match i {
                    0 => {
                        assert!(line.starts_with("POST /v1/research/artifacts "));
                        json!({"sha256":sha,"ref":digest})
                    }
                    1 => {
                        assert!(line.starts_with("POST /v1/research/runs "));
                        saved = serde_json::from_slice::<Value>(&b).unwrap()["runs"][0].clone();
                        assert_eq!(saved["evidence_refs"].as_array().unwrap().len(), 2);
                        saved["project"] = json!("lab");
                        saved["baseline"] = json!(false);
                        // Server committed but the connection closed before HTTP status.
                        continue;
                    }
                    _ => {
                        assert!(line.starts_with("GET /v1/research/runs?"));
                        assert!(line.contains("project=lab") && line.contains("id=receipt008"));
                        json!({"data":[saved.clone()],"total":1})
                    }
                }
                .to_string();
                write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        sync_to_cloud(
            &api,
            "test-me",
            Some("lab"),
            &run,
            &[(log, raw.to_vec()), (report, raw.to_vec())],
            || None,
        )
        .unwrap();
        h.join().unwrap();
    }
}
