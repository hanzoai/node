// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A successful managed measurement survives a lost Tasks ack or expired session.
//! Only a lease for the same execution, input, worker, API and identity may retry
//! the upload. A new execution is a fresh trial. Command failures are retryable.
//! The ledger never stores credentials or needs to reopen a mutable workspace.
use super::*;

pub(crate) struct Delivery {
    job: String,
    scope: String,
}

impl Delivery {
    pub(crate) fn new(
        workflow: &str,
        execution: &str,
        worker: &str,
        api: &str,
        input: &Value,
        token: &str,
    ) -> io::Result<Self> {
        if [workflow, execution, worker, api, token]
            .iter()
            .any(|s| s.trim().is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing research delivery identity",
            ));
        }
        let mut input = input.clone();
        if let Some(values) = input.as_object_mut() {
            values.remove("_attempt");
        }
        let job = sha256_hex(
            json!(["task/v1", workflow, execution, worker, api, input])
                .to_string()
                .as_bytes(),
        );
        let scope = me::lease_binding(token);
        Ok(Self { job, scope })
    }
}

type Blobs = Vec<(ArtifactDigest, Vec<u8>)>;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS research_deliveries (
        job TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        run_id TEXT UNIQUE NOT NULL
    );
    CREATE TABLE IF NOT EXISTS research_pending (
        run_id TEXT NOT NULL,
        part INTEGER NOT NULL,
        content BLOB NOT NULL,
        PRIMARY KEY(run_id, part)
    ) WITHOUT ROWID;";

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "research receipt or pending evidence is inconsistent",
    )
}

fn check(art: &ArtifactDigest, bytes: &[u8]) -> io::Result<()> {
    if art.bytes != bytes.len()
        || art.sha256 != sha256_hex(bytes)
        || art.r#ref != format!("sha256:{}", art.sha256)
    {
        return Err(invalid());
    }
    Ok(())
}

/// The run's pending upload bytes, one per artifact in order, each matching its digest.
fn pending(db: &Connection, run: &LocalResearchRun) -> io::Result<Blobs> {
    let mut stmt = db
        .prepare("SELECT part,content FROM research_pending WHERE run_id=?1 ORDER BY part")
        .map_err(io::Error::other)?;
    let mut rows = stmt.query([&run.id]).map_err(io::Error::other)?;
    let mut blobs = Vec::new();
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        let i = blobs.len();
        if row.get::<_, i64>(0).map_err(io::Error::other)? != i as i64 {
            return Err(invalid());
        }
        let art = run.artifacts.get(i).ok_or_else(invalid)?;
        let bytes: Vec<u8> = row.get(1).map_err(io::Error::other)?;
        check(art, &bytes)?;
        blobs.push((art.clone(), bytes));
    }
    if blobs.len() != run.artifacts.len() {
        return Err(invalid());
    }
    Ok(blobs)
}

/// Writes the finished run and the bytes it will upload.
fn stage_in(tx: &Connection, run: &LocalResearchRun, blobs: &[(ArtifactDigest, Vec<u8>)]) -> io::Result<()> {
    let payload = serde_json::to_string(run).map_err(io::Error::other)?;
    if tx
        .execute(
            "UPDATE research_runs SET payload=?2 WHERE id=?1",
            params![run.id, payload],
        )
        .map_err(io::Error::other)?
        != 1
    {
        return Err(invalid());
    }
    for (pos, (_, bytes)) in blobs.iter().enumerate() {
        tx.execute(
            "INSERT INTO research_pending(run_id,part,content) VALUES (?1,?2,?3)",
            params![run.id, pos as i64, bytes],
        )
        .map_err(io::Error::other)?;
    }
    Ok(())
}

fn consistent(run: &LocalResearchRun, blobs: &[(ArtifactDigest, Vec<u8>)]) -> io::Result<()> {
    if run.cloud_synced || run.artifacts.len() != blobs.len() || blobs.is_empty() {
        return Err(invalid());
    }
    for (art, (meta, bytes)) in run.artifacts.iter().zip(blobs) {
        if art != meta {
            return Err(invalid());
        }
        check(art, bytes)?;
    }
    Ok(())
}

impl Research {
    /// Store the finished observation and its immutable upload bytes together
    /// before any network I/O. A completed delivery always keeps its original ID.
    pub(super) fn stage_delivery(
        &self,
        key: &Delivery,
        run: &LocalResearchRun,
        blobs: &[(ArtifactDigest, Vec<u8>)],
    ) -> io::Result<()> {
        if run.status != "complete" {
            return Err(invalid());
        }
        consistent(run, blobs)?;
        self.with_db(|db| {
            let tx = db.unchecked_transaction().map_err(io::Error::other)?;
            stage_in(&tx, run, blobs)?;
            tx.execute(
                "INSERT INTO research_deliveries(job,scope,run_id) VALUES (?1,?2,?3)",
                params![key.job, key.scope, run.id],
            )
            .map_err(io::Error::other)?;
            tx.commit().map_err(io::Error::other)
        })
    }

    /// The same for a run no job delivers: a retry of its id uploads these bytes once.
    pub(super) fn stage(
        &self,
        run: &LocalResearchRun,
        blobs: &[(ArtifactDigest, Vec<u8>)],
    ) -> io::Result<()> {
        consistent(run, blobs)?;
        self.with_db(|db| {
            let tx = db.unchecked_transaction().map_err(io::Error::other)?;
            stage_in(&tx, run, blobs)?;
            tx.commit().map_err(io::Error::other)
        })
    }

    /// What `run` has yet to upload; fails when the saved bytes do not match its artifacts.
    pub(super) fn pending(&self, run: &LocalResearchRun) -> io::Result<Blobs> {
        self.with_db(|db| pending(db, run))
    }

    pub(super) fn saved_delivery(
        &self,
        key: &Delivery,
    ) -> io::Result<Option<(LocalResearchRun, Blobs)>> {
        self.with_db(|db| {
            let found = db
                .query_row(
                    "SELECT d.scope,d.run_id,r.payload FROM research_deliveries d
                 LEFT JOIN research_runs r ON r.id=d.run_id WHERE d.job=?1",
                    [&key.job],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(io::Error::other)?;
            let Some((scope, id, payload)) = found else {
                return Ok(None);
            };
            if key.scope != scope {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "research delivery identity or inputs changed",
                ));
            }
            let mut run: LocalResearchRun =
                serde_json::from_str(&payload).map_err(io::Error::other)?;
            if run.id != id
                || run.status != "complete"
                || run.artifacts.is_empty()
                || run.exit_code != Some(0)
            {
                return Err(invalid());
            }
            let mut blobs = Vec::new();
            if !run.cloud_synced {
                blobs = pending(db, &run)?;
                // A successful command has no execution error. Discard only
                // the expired upload diagnostic when making a fresh attempt.
                run.error = None;
            }
            Ok(Some((run, blobs)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn open(root: &Path) -> Research {
        let ledger = Arc::new(Ledger::open(root.join("ledger")));
        let mut research = Research::with_db_path(root.join("runs.sqlite"), ledger);
        research.allow_workspace = true;
        research
    }

    fn key(input: &Value, token: &str) -> Delivery {
        Delivery::new(
            "job1",
            "run1",
            "device",
            "https://api.hanzo.ai",
            input,
            token,
        )
        .unwrap()
    }

    fn request(root: &Path, id: &str) -> ExecuteResearchReq {
        serde_json::from_value(json!({
            "benchmark":"receipt-recovery", "sandbox":"workspace", "workspace":root,
            "id":id, "sync_cloud":true, "artifact_paths":["measurement.log"],
            "command":"printf x >> invocations && printf 'original' > measurement.log && printf 'log'"
        })).unwrap()
    }

    #[tokio::test]
    async fn redelivery_after_expiry_preserves_original_bytes_and_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let first = open(root);
        let initial = json!({"_attempt":1,"study_id":"s"});
        let run = first
            .execute_with_sync_bearer(
                "tasks-worker",
                request(root, "task_job1"),
                Some(key(&initial, "token")),
                || None,
            )
            .await
            .unwrap();
        assert_eq!(run.status, "complete", "{:?}", run.error);
        assert!(!run.cloud_synced);
        assert_eq!(run.artifacts.len(), 2);
        drop(first);

        fs::write(root.join("measurement.log"), "replacement").unwrap();
        let reopened = open(root);
        let next = json!({"_attempt":2,"study_id":"s"});
        let (receipt, pending) = reopened
            .saved_delivery(&key(&next, "token"))
            .unwrap()
            .unwrap();
        assert_eq!(receipt.id, "task_job1");
        assert_eq!(pending[1].1, b"original");
        assert_eq!(pending[0].0.path, "execution.log");
        assert!(receipt.error.is_none());

        let retry = reopened
            .execute_with_sync_bearer(
                "tasks-worker",
                request(root, "attempt_job1_2"),
                Some(key(&next, "token")),
                || None,
            )
            .await
            .unwrap();
        assert_eq!(retry.id, run.id);
        assert_eq!(retry.artifacts, run.artifacts);
        assert!(reopened.get_run("attempt_job1_2").unwrap().is_none());
        assert_eq!(fs::read(root.join("invocations")).unwrap(), b"x");

        let changed = key(&json!({"study_id":"other"}), "token");
        assert!(reopened.saved_delivery(&changed).unwrap().is_none());
        for k in [key(&next, "someone-else")] {
            assert_eq!(
                reopened.saved_delivery(&k).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        let distinct = Delivery::new(
            "job1",
            "another",
            "device",
            "https://api.hanzo.ai",
            &next,
            "token",
        )
        .unwrap();
        assert!(reopened.saved_delivery(&distinct).unwrap().is_none());
        let mut ack = receipt;
        ack.cloud_synced = true;
        reopened.save_run(&ack).unwrap();
        let after_ack = reopened
            .execute_with_sync_bearer(
                "tasks-worker",
                request(root, "attempt_job1_3"),
                Some(key(&next, "token")),
                || panic!("the upload was already acknowledged"),
            )
            .await
            .unwrap();
        assert!(after_ack.cloud_synced);
        assert_eq!(after_ack.id, run.id);
        assert_eq!(fs::read(root.join("invocations")).unwrap(), b"x");
        let n: i64 = reopened
            .with_db(|db| {
                db.query_row("SELECT COUNT(*) FROM research_pending", [], |r| r.get(0))
                    .map_err(io::Error::other)
            })
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn missing_or_corrupt_receipts_prevent_resync_and_reexecution() {
        let dir = tempfile::tempdir().unwrap();
        let r = open(dir.path());
        let key = || key(&json!({}), "actor");
        let original = r
            .execute_with_sync_bearer(
                "tasks-worker",
                request(dir.path(), "first"),
                Some(key()),
                || None,
            )
            .await
            .unwrap();
        assert_eq!(original.artifacts.len(), 2);
        for sql in [
            "UPDATE research_pending SET content=x'010203' WHERE part=1",
            "DELETE FROM research_pending WHERE part=1",
        ] {
            r.with_db(|db| db.execute_batch(sql).map_err(io::Error::other))
                .unwrap();
            let err = r
                .execute_with_sync_bearer(
                    "tasks-worker",
                    request(dir.path(), "other"),
                    Some(key()),
                    || panic!("must not upload"),
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(fs::read(dir.path().join("invocations")).unwrap(), b"x");
    }

    #[test]
    fn credential_binding_changes_only_with_identity_or_opaque_key() {
        let token = |sub: &str, exp: u32, org: &str| {
            let value = json!({"sub":sub,"exp":exp,"owner":"org","org":org});
            let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
            format!("header.{claims}.sig")
        };
        let k = |s: &str| key(&json!({}), s).scope;
        assert_eq!(k(&token("a", 1000, "org")), k(&token("a", 2000, "org")));
        assert_ne!(k(&token("a", 1000, "org")), k(&token("b", 2000, "org")));
        assert_ne!(
            k(&token("a", 1000, "org")),
            k(&token("a", 1000, "elsewhere"))
        );
        assert_ne!(k("opaque1"), k("opaque2"));
    }
}
