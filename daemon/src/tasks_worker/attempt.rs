//! A lease redelivery is one attempt. A new claim is a different observation.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(super) fn receipt_id(workflow: &str, run: &str, attempt: u32) -> String {
    // Preserve existing short first-attempt IDs. Use a distinct namespace for
    // subsequent attempts and for workflows with independently named runs.
    if attempt.max(1) == 1 && workflow == run && workflow.len() <= 123 {
        return format!("task_{workflow}");
    }
    let digest = Sha256::digest(format!("{workflow}\0{run}"));
    format!("attempt_{digest:x}_{}", attempt.max(1))
}

pub(super) fn attribution(
    input: &Value,
    workflow: &str,
    run: &str,
    attempt: u32,
    worker: &str,
) -> String {
    // Never copy arbitrary job bodies, tokens or commands into the ledger.
    let mut data = json!({"schema":"scientist/v1","source":"declared","workflow_id":workflow,
        "execution_id":run,"attempt":attempt.max(1),"worker":worker});
    for key in [
        "agent_id",
        "model",
        "model_revision",
        "reasoning_effort",
        "harness",
        "harness_revision",
        "protocol",
        "trial",
        "mcp_version",
        "mcp_client",
    ] {
        let value = if key == "mcp_client" {
            &input["mcp_client"]
        } else {
            &input["scientist"][key]
        };
        data[key] = json!(crate::research::scientist_label(value).unwrap_or("unknown"));
    }
    data.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retries_have_distinct_bounded_ids_and_redelivery_is_stable() {
        let wf = "gpu-1797622611691-1";
        assert_eq!(receipt_id(wf, wf, 1), format!("task_{wf}"));
        let second = receipt_id(wf, wf, 2);
        assert_eq!(second, receipt_id(wf, wf, 2));
        assert_ne!(second, receipt_id(wf, wf, 1));
        assert_ne!(second, receipt_id(wf, "another", 2));
        assert_ne!(second, receipt_id(wf, wf, 3));
        assert_ne!(second, receipt_id(&second, &second, 1));
        let long = "x".repeat(128);
        assert!(receipt_id(&long, &long, 1).len() <= 128);
    }
    #[test]
    fn mcp_client_comes_from_the_receiving_transport() {
        let mut input = json!({"mcp_client":"agent-kit@1","scientist":{"mcp_client":"forged"}});
        let capture = |v: &Value| {
            serde_json::from_str::<Value>(&attribution(v, "job", "run", 1, "node")).unwrap()
        };
        assert_eq!(capture(&input)["mcp_client"], "agent-kit@1");
        input["mcp_client"] = json!("untrusted credentials");
        assert_eq!(capture(&input)["mcp_client"], "unknown");
    }
    #[test]
    fn records_claim_identity_not_job_attempt_or_model_under_test() {
        let input = json!({"system":"zen7","_attempt":99,"scientist":{"model":"fable-5.2","harness":"gen","reasoning_effort":"high","secret":"hidden"}});
        let raw = attribution(&input, "job", "run", 2, "evo");
        let row: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(row["model"], "fable-5.2");
        assert_eq!(row["reasoning_effort"], "high");
        assert_eq!(row["attempt"], 2);
        assert_eq!(row["model_revision"], "unknown");
        assert!(!raw.contains("hidden"));
        assert!(!raw.contains("zen7"));
    }
}
