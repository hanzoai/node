// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a run's id means and what a second request for it is given.
//!
//! An id is taken by one atomic insert (`Research::reserve_run`), and the row that holds it
//! records the caller (`owner`), a digest of the request (`request`) and the runtime
//! (`sandbox`). Ids come from three places: a request without one gets `run_<nanos>_<pid>_<seq>`
//! (`next_run_id`); the task worker sends `task_<workflow>` or
//! `attempt_<sha256(workflow, execution)>_<attempt>` (`tasks_worker/attempt.rs`); anything else
//! is the caller's own. A request whose owner, digest and runtime equal the holder's is a
//! retry of that run and is given the stored run; any other request for the id is refused
//! without writing, so two different requests never hold one id. A run that stops without
//! finishing is saved as interrupted, so its id is never held by a `running` row for good.
use super::*;

/// A `running` row this old belongs to a process that is gone: no run may ask for
/// longer than `MAX_COMPUTE_SECONDS`, and an hour covers the upload after it.
const STALE_RUN_SECONDS: u64 = MAX_COMPUTE_SECONDS + 3_600;

/// Digest of what decides a run: the request's command, where and how it runs, what is
/// recorded about it and where it is uploaded. A retry must repeat all of it.
pub(super) fn request_digest(req: &ExecuteResearchReq, benchmark: &str, command: &str) -> String {
    let fields = json!([
        benchmark,
        req.split.trim(),
        req.system.trim(),
        command,
        req.workspace.as_deref().map(str::trim),
        req.sandbox,
        req.hypothesis_id,
        req.candidate_id,
        req.study_id,
        req.artifact_paths,
        req.max_compute_seconds,
        req.questions,
        req.sync_cloud,
        req.cloud_api,
        req.project,
        req.owner_host,
        req.scientist,
    ]);
    sha256_hex(fields.to_string().as_bytes())
}

/// A retry is the run it retries: the same caller, the same request, the same runtime.
/// It gets the stored record and executes nothing. Another caller or request is a
/// conflict, and so is a run that has not finished.
fn replay(
    prior: LocalResearchRun,
    who: &str,
    request: &str,
    sandbox: &str,
) -> io::Result<LocalResearchRun> {
    if prior.owner != who || prior.request != request || prior.sandbox != sandbox {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "research run ID already exists for a different request",
        ));
    }
    if prior.status == "running" {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("research run {} is still running", prior.id),
        ));
    }
    Ok(prior)
}

/// A run that never finished: its process is gone, or its request was cancelled.
fn interrupted(run: &mut LocalResearchRun) {
    run.status = "faulted".to_string();
    run.completion = "partial".to_string();
    run.error = Some("interrupted".to_string());
    run.ended_at = Some(rfc3339_utc(now_secs()));
}

/// `error` without the clause a failed upload appended to it.
fn without_sync_failure(error: Option<String>) -> Option<String> {
    let error = error?;
    let head = match error.find("cloud sync failed") {
        Some(at) => error[..at].trim_end_matches(|c: char| c == ';' || c == '.' || c.is_whitespace()),
        None => error.as_str(),
    };
    (!head.is_empty()).then(|| head.to_string())
}

/// Turns `running` rows older than `STALE_RUN_SECONDS` into interrupted runs, so an id
/// whose process died does not answer 409 forever. Returns how many it turned.
pub(super) fn sweep_stale(c: &Connection) -> io::Result<usize> {
    let cutoff = rfc3339_utc(now_secs().saturating_sub(STALE_RUN_SECONDS));
    let mut stmt = c
        .prepare("SELECT id, payload FROM research_runs WHERE payload LIKE '%\"status\":\"running\"%'")
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(io::Error::other)?
        .collect::<Result<Vec<(String, String)>, _>>()
        .map_err(io::Error::other)?;
    let mut swept = 0;
    for (id, raw) in rows {
        let Ok(mut run) = serde_json::from_str::<LocalResearchRun>(&raw) else {
            continue;
        };
        if run.status == "running" && run.started_at < cutoff {
            interrupted(&mut run);
            let payload = serde_json::to_string(&run).map_err(io::Error::other)?;
            c.execute(
                "UPDATE research_runs SET payload = ?1 WHERE id = ?2",
                params![payload, id],
            )
            .map_err(io::Error::other)?;
            swept += 1;
        }
    }
    Ok(swept)
}

/// A reserved run is finished or interrupted. Dropped before `done`, it saves the run as
/// interrupted: a cancelled request, a client that went away and an early return all leave
/// a finished row instead of a `running` one that answers 409 for the id forever.
pub(super) struct Reserved<'a> {
    pub(super) research: &'a Research,
    pub(super) who: &'a str,
    pub(super) id: String,
    pub(super) done: bool,
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.done {
            if let Err(e) = self.research.interrupt(self.who, &self.id) {
                eprintln!("hanzod research: could not save run {} as interrupted: {e}", self.id);
            }
        }
    }
}

impl Research {
    /// Answers a request whose id already names a run. Only the same caller repeating the
    /// same request is answered, with the stored run and an audit entry; nothing executes.
    /// A run that finished but never uploaded gets one more upload from the bytes staged
    /// with it.
    pub(super) async fn replayed(
        &self,
        who: &str,
        req: &ExecuteResearchReq,
        prior: LocalResearchRun,
        request: &str,
        sandbox: &str,
        resolve: impl FnOnce() -> Option<String> + Send + 'static,
        renew: impl FnOnce() -> Option<String> + Send + 'static,
    ) -> io::Result<LocalResearchRun> {
        let mut run = replay(prior, who, request, sandbox)?;
        if req.sync_cloud && !run.cloud_synced && !run.artifacts.is_empty() {
            let blobs = self.pending(&run)?;
            let _active_guard = self.hold_active_guard();
            run.error = without_sync_failure(run.error.take());
            self.upload_measurement(&mut run, blobs, req.project.clone(), resolve, renew).await?;
            self.save_run(&run)?;
        }
        self.ledger.record(
            who,
            "research.replay",
            &format!("{} status={} synced={}", run.id, run.status, run.cloud_synced),
        );
        Ok(run)
    }

    /// Saves a run that is still `running` as interrupted.
    fn interrupt(&self, who: &str, id: &str) -> io::Result<()> {
        let Some(mut run) = self.get_run(id)? else {
            return Ok(());
        };
        if run.status != "running" {
            return Ok(());
        }
        interrupted(&mut run);
        self.save_run(&run)?;
        self.ledger.record(who, "research.interrupt", &run.id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tests::test_upload_server;

    #[test]
    fn a_new_request_never_shares_a_run_id() {
        let ids: std::collections::HashSet<String> = (0..10_000).map(|_| next_run_id()).collect();
        assert_eq!(ids.len(), 10_000);
        assert!(ids.iter().all(|id| validate_run_id(id).is_ok()));
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..1_000).map(|_| next_run_id()).collect::<Vec<_>>()))
            .collect();
        let mut all = std::collections::HashSet::new();
        for t in threads {
            for id in t.join().unwrap() {
                assert!(all.insert(id), "two requests got one run id");
            }
        }
    }

    /// One research request in `ws`: it appends a line to `runs.log`, so the lines
    /// count the executions. `patch` overrides any field.
    fn request(id: Option<&str>, ws: &Path, patch: Value) -> ExecuteResearchReq {
        let mut body = json!({
            "id": id, "benchmark": "retry", "command": "echo ran >> runs.log",
            "workspace": ws, "sandbox": "workspace", "max_compute_seconds": 10
        });
        body.as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    }

    fn executions(ws: &Path) -> usize {
        std::fs::read_to_string(ws.join("runs.log"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn already_exists(r: &io::Result<LocalResearchRun>) -> bool {
        matches!(r, Err(e) if e.kind() == io::ErrorKind::AlreadyExists)
    }

    fn research_in(dir: &Path) -> Research {
        let ledger = Arc::new(Ledger::open(dir.join("ledger")));
        let mut research = Research::with_db_path(dir.join("runs.sqlite"), ledger);
        research.allow_workspace = true;
        research
    }

    #[tokio::test]
    async fn an_id_is_taken_once_and_the_rest_are_given_its_holder() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let made = research.execute("alice", request(Some("held"), &ws, json!({})), None).await.unwrap();

        let mut rival = made.clone();
        rival.owner = "bob".into();
        rival.command = "echo other".into();
        rival.request = "another digest".into();
        rival.status = "running".into();
        let holder = research.reserve_run(&rival).unwrap().expect("the id is held");
        assert_eq!(holder.owner, "alice");
        assert_eq!(holder.started_at, made.started_at);
        // The refused request wrote nothing.
        let stored = research.get_run("held").unwrap().unwrap();
        assert_eq!((stored.owner.as_str(), stored.command.as_str()), ("alice", "echo ran >> runs.log"));
        assert_eq!(stored.status, "complete");
        assert_eq!(research.list_runs().unwrap().len(), 1);
        rival.id = "free".into();
        assert!(research.reserve_run(&rival).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_retry_is_the_same_run_and_a_new_request_is_a_new_run() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let req = |id: Option<&str>, command: &str| request(id, &ws, json!({ "command": command }));

        let first = research
            .execute("alice", req(Some("attempt-1"), "echo ran >> runs.log"), None)
            .await
            .unwrap();
        assert_eq!(first.status, "complete", "{:?}", first.error);
        assert_eq!(executions(&ws), 1);

        // The same id and request again: the same run, nothing executes.
        let retry = research
            .execute("alice", req(Some("attempt-1"), "echo ran >> runs.log"), None)
            .await
            .unwrap();
        assert_eq!(retry.id, first.id);
        assert_eq!(retry.started_at, first.started_at);
        assert_eq!(retry.artifacts, first.artifacts);
        assert_eq!(executions(&ws), 1);

        // The same id with another request is a conflict, and overwrites nothing.
        let clash = research
            .execute("alice", req(Some("attempt-1"), "echo other >> runs.log"), None)
            .await;
        assert!(already_exists(&clash));
        assert_eq!(executions(&ws), 1);

        // A failed run retries as that failure, not as "already exists".
        let failed = research.execute("alice", req(Some("attempt-2"), "exit 3"), None).await.unwrap();
        assert_eq!(failed.status, "faulted");
        let failed_again = research.execute("alice", req(Some("attempt-2"), "exit 3"), None).await.unwrap();
        assert_eq!(failed_again.started_at, failed.started_at);
        assert_eq!(failed_again.error, failed.error);
        assert!(failed_again.error.as_deref().unwrap_or("").contains("status 3"));

        // A run that has not finished is never replayed as finished.
        let mut unfinished = first.clone();
        unfinished.id = "attempt-3".into();
        unfinished.status = "running".into();
        assert!(research.reserve_run(&unfinished).unwrap().is_none());
        let busy = research
            .execute("alice", req(Some("attempt-3"), "echo ran >> runs.log"), None)
            .await;
        assert!(already_exists(&busy));
        assert_eq!(executions(&ws), 1);

        // Requests without an id are new requests: each gets its own id and runs.
        let a = research.execute("alice", req(None, "echo ran >> runs.log"), None).await.unwrap();
        let b = research.execute("alice", req(None, "echo ran >> runs.log"), None).await.unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(executions(&ws), 3);
    }

    #[tokio::test]
    async fn only_the_caller_that_made_a_run_is_given_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let id = Some("task_wf");

        let made = research.execute("tasks-worker", request(id, &ws, json!({})), None).await.unwrap();
        assert_eq!(made.owner, "tasks-worker");

        // Another caller with the exact id and request gets a conflict, not the record.
        let squatter = research.execute("mallory", request(id, &ws, json!({})), None).await;
        assert!(already_exists(&squatter));
        // The same caller is given the run back, and the replay leaves an audit entry.
        let again = research.execute("tasks-worker", request(id, &ws, json!({})), None).await.unwrap();
        assert_eq!(again.started_at, made.started_at);
        assert_eq!(executions(&ws), 1);
        let audit = std::fs::read_to_string(dir.path().join("ledger")).unwrap();
        assert!(audit.lines().any(|l| l.contains("research.replay") && l.contains("tasks-worker")));

        // A row from before runs had owners is nobody's retry.
        let mut legacy = made.clone();
        legacy.id = "legacy".into();
        legacy.owner = String::new();
        legacy.request = String::new();
        assert!(research.reserve_run(&legacy).unwrap().is_none());
        let old = research.execute("tasks-worker", request(Some("legacy"), &ws, json!({})), None).await;
        assert!(already_exists(&old));
        assert_eq!(executions(&ws), 1);
    }

    #[tokio::test]
    async fn every_part_of_a_request_must_repeat_for_a_retry() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let id = Some("task_parts");
        research.execute("alice", request(id, &ws, json!({})), None).await.unwrap();

        for patch in [
            json!({"candidate_id": "c"}),
            json!({"study_id": "s"}),
            json!({"hypothesis_id": "h"}),
            json!({"artifact_paths": ["out.txt"]}),
            json!({"max_compute_seconds": 11}),
            json!({"sync_cloud": true}),
            json!({"questions": 5}),
            json!({"split": "dev"}),
            json!({"system": "other"}),
            json!({"project": "p"}),
        ] {
            let r = research.execute("alice", request(id, &ws, patch.clone()), None).await;
            assert!(already_exists(&r), "{patch} was answered with the stored run");
        }
        assert_eq!(executions(&ws), 1);

        // The runtime policy is applied first: a host run is never the answer to a
        // request the host may not run, or to one that asks for the VM.
        let mut closed = research_in(dir.path());
        closed.allow_workspace = false;
        let denied = closed.execute("alice", request(id, &ws, json!({})), None).await;
        assert!(matches!(denied, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput));
        let vm = research.execute("alice", request(id, &ws, json!({"sandbox": "hanzo-vm"})), None).await;
        assert!(matches!(vm, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(executions(&ws), 1);
    }

    #[test]
    fn a_request_digest_covers_everything_that_decides_a_run() {
        let make = |patch: Value| {
            let mut body = json!({"benchmark": "b", "command": "c", "split": "test", "system": "s"});
            body.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            serde_json::from_value::<ExecuteResearchReq>(body).unwrap()
        };
        let digest = |r: &ExecuteResearchReq| request_digest(r, "b", "c");
        let base = digest(&make(json!({})));
        // The id names the run and padding is not content.
        assert_eq!(base, digest(&make(json!({"id": "other", "split": " test "}))));
        for patch in [
            json!({"workspace": "/w"}),
            json!({"sandbox": "workspace"}),
            json!({"hypothesis_id": "h"}),
            json!({"candidate_id": "c"}),
            json!({"study_id": "s"}),
            json!({"artifact_paths": ["a"]}),
            json!({"max_compute_seconds": 5}),
            json!({"questions": 2}),
            json!({"sync_cloud": true}),
            json!({"cloud_api": "https://api.hanzo.ai"}),
            json!({"project": "p"}),
            json!({"split": "dev"}),
            json!({"system": "t"}),
        ] {
            assert_ne!(base, digest(&make(patch.clone())), "{patch}");
        }
        let mut owner = make(json!({}));
        owner.owner_host = true;
        assert_ne!(base, digest(&owner));
        let mut researcher = make(json!({}));
        researcher.scientist = Some("{\"agent_id\":\"x\"}".into());
        assert_ne!(base, digest(&researcher));
        let plain = make(json!({}));
        assert_ne!(base, request_digest(&plain, "b2", "c"));
        assert_ne!(base, request_digest(&plain, "b", "c2"));
    }

    /// True while the process `pid` exists and has not exited (a zombie has).
    fn alive(pid: &str) -> bool {
        let out = proc::bg_std_cmd("ps").args(["-o", "stat=", "-p", pid]).output().unwrap();
        let state = String::from_utf8_lossy(&out.stdout);
        !state.trim().is_empty() && !state.trim().starts_with('Z')
    }

    #[tokio::test]
    async fn a_cancelled_run_is_saved_as_interrupted_and_its_retry_gets_that_run() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let slow = |id| request(Some(id), &ws, json!({"command": "echo $$ > pid && exec sleep 30"}));

        // The request goes away while its command runs.
        tokio::select! {
            _ = research.execute("alice", slow("orphan"), None) => panic!("sleep 30 ended first"),
            _ = async {
                while !ws.join("pid").exists()
                    || std::fs::read_to_string(ws.join("pid")).unwrap_or_default().trim().is_empty()
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } => {}
        }

        let stopped = research.get_run("orphan").unwrap().unwrap();
        assert_eq!(stopped.status, "faulted");
        assert_eq!(stopped.completion, "partial");
        assert_eq!(stopped.error.as_deref(), Some("interrupted"));
        assert!(stopped.ended_at.is_some());
        let audit = std::fs::read_to_string(dir.path().join("ledger")).unwrap();
        assert!(audit.lines().any(|l| l.contains("research.interrupt") && l.contains("orphan")));

        // The command is gone with the request.
        let pid = std::fs::read_to_string(ws.join("pid")).unwrap().trim().to_string();
        for _ in 0..100 {
            if !alive(&pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!alive(&pid), "the cancelled command is still running");

        // Its retry is that run, not a second execution and not a conflict.
        let retry = research.execute("alice", slow("orphan"), None).await.unwrap();
        assert_eq!(retry.started_at, stopped.started_at);
        assert_eq!(retry.error.as_deref(), Some("interrupted"));
        // Another caller is refused the same id.
        let other = research.execute("bob", slow("orphan"), None).await;
        assert!(already_exists(&other));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_retries_of_one_request_are_one_run() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = Arc::new(research_in(dir.path()));
        let attempt = |research: Arc<Research>, ws: PathBuf| async move {
            // A retry that finds the run still running asks again, as a redelivery does.
            loop {
                let req = request(
                    Some("task_hammer"),
                    &ws,
                    json!({"command": "echo ran >> runs.log && sleep 0.3"}),
                );
                match research.execute("alice", req, None).await {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists
                        && e.to_string().contains("still running") =>
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    other => return other,
                }
            }
        };

        let tasks: Vec<_> = (0..48)
            .map(|_| tokio::spawn(attempt(research.clone(), ws.clone())))
            .collect();
        let mut runs = Vec::new();
        for t in tasks {
            runs.push(t.await.unwrap().unwrap());
        }
        assert_eq!(executions(&ws), 1, "one request ran more than once");
        assert!(runs.iter().all(|r| r.id == "task_hammer" && r.status == "complete"));
        assert!(runs.iter().all(|r| r.started_at == runs[0].started_at && r.artifacts == runs[0].artifacts));
        assert_eq!(research.list_runs().unwrap().len(), 1);

        // Retries after it finished: the same run again, still one execution.
        let late: Vec<_> = (0..48)
            .map(|_| tokio::spawn(attempt(research.clone(), ws.clone())))
            .collect();
        for t in late {
            assert_eq!(t.await.unwrap().unwrap().started_at, runs[0].started_at);
        }
        assert_eq!(executions(&ws), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_requests_for_one_id_never_share_it() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = Arc::new(research_in(dir.path()));

        // Sixteen different requests and two callers name one id at once: one is run, the
        // rest are refused, and the row belongs to the one that was run.
        let tasks: Vec<_> = (0..16)
            .map(|i| {
                let research = research.clone();
                let req = request(
                    Some("contested"),
                    &ws,
                    json!({"command": format!("echo {i} >> runs.log && sleep 0.2")}),
                );
                let who = if i % 2 == 0 { "alice" } else { "bob" };
                tokio::spawn(async move { (i, who, research.execute(who, req, None).await) })
            })
            .collect();
        let mut won = Vec::new();
        for t in tasks {
            let (i, who, result) = t.await.unwrap();
            match result {
                Ok(run) => won.push((i, who, run)),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}"),
            }
        }
        assert_eq!(won.len(), 1);
        assert_eq!(executions(&ws), 1);
        let (i, who, run) = &won[0];
        let stored = research.get_run("contested").unwrap().unwrap();
        assert_eq!(stored.owner, *who);
        assert_eq!(stored.command, format!("echo {i} >> runs.log && sleep 0.2"));
        assert_eq!(stored.started_at, run.started_at);
        assert_eq!(research.list_runs().unwrap().len(), 1);

        // Requests without an id are never retries of one another: every one runs.
        let anonymous: Vec<_> = (0..16)
            .map(|_| {
                let research = research.clone();
                let req = request(None, &ws, json!({"command": "echo ran >> runs.log"}));
                tokio::spawn(async move { research.execute("alice", req, None).await })
            })
            .collect();
        let mut ids = std::collections::HashSet::new();
        for t in anonymous {
            assert!(ids.insert(t.await.unwrap().unwrap().id));
        }
        assert_eq!(ids.len(), 16);
        assert_eq!(executions(&ws), 17);
    }

    #[tokio::test]
    async fn a_restart_interrupts_stale_running_rows_and_keeps_young_ones() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let done = research.execute("alice", request(Some("done"), &ws, json!({})), None).await.unwrap();

        let mut stale = done.clone();
        stale.id = "stale".into();
        stale.status = "running".into();
        stale.started_at = rfc3339_utc(now_secs() - STALE_RUN_SECONDS - 60);
        assert!(research.reserve_run(&stale).unwrap().is_none());
        let mut young = done.clone();
        young.id = "young".into();
        young.status = "running".into();
        young.started_at = rfc3339_utc(now_secs());
        assert!(research.reserve_run(&young).unwrap().is_none());

        // A new process opens the same database.
        let restarted = research_in(dir.path());
        let swept = restarted.get_run("stale").unwrap().unwrap();
        assert_eq!(swept.status, "faulted");
        assert_eq!(swept.error.as_deref(), Some("interrupted"));
        assert_eq!(restarted.get_run("young").unwrap().unwrap().status, "running");
        assert_eq!(restarted.get_run("done").unwrap().unwrap().status, "complete");
        let audit = std::fs::read_to_string(dir.path().join("ledger")).unwrap();
        assert!(audit.contains("research.sweep"));
    }

    #[test]
    fn an_upload_failure_is_removed_from_the_error_once_it_is_made_good() {
        let cut = |e: &str| without_sync_failure(Some(e.to_string()));
        assert_eq!(
            cut("command exited with status 1; cloud sync failed: runs: timed out"),
            Some("command exited with status 1".to_string())
        );
        assert_eq!(
            cut("boom. cloud sync failed: no matching credential available"),
            Some("boom".to_string())
        );
        assert_eq!(cut("cloud sync failed: runs: timed out"), None);
        assert_eq!(cut("plain"), Some("plain".to_string()));
        assert_eq!(without_sync_failure(None), None);
    }

    fn pending_rows(research: &Research) -> i64 {
        research
            .with_db(|db| {
                db.query_row("SELECT COUNT(*) FROM research_pending", [], |r| r.get(0))
                    .map_err(io::Error::other)
            })
            .unwrap()
    }

    #[tokio::test]
    async fn a_replay_uploads_once_what_the_first_run_could_not() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let (addr, seen, server) = test_upload_server(false).await;
        let api = format!("http://{addr}");
        let mut research = research_in(dir.path());
        research.cloud_api = api.clone();
        let req = || {
            request(
                Some("task_up"),
                &ws,
                json!({"sync_cloud": true, "cloud_api": api, "artifact_paths": ["runs.log"]}),
            )
        };

        // No credential: the run completes, nothing is sent, and what it would send is saved.
        let first = research.execute_with_sync_bearer("alice", req(), None, || None).await.unwrap();
        assert_eq!(first.status, "complete", "{:?}", first.error);
        assert!(!first.cloud_synced);
        assert_eq!(first.artifacts.len(), 2);
        assert_eq!(pending_rows(&research), 2);

        // Retried without one: the stored run again, one diagnostic, nothing sent.
        let still = research.execute_with_sync_bearer("alice", req(), None, || None).await.unwrap();
        assert_eq!(still.started_at, first.started_at);
        assert!(!still.cloud_synced);
        assert_eq!(still.error.as_deref().unwrap().matches("cloud sync failed").count(), 1);
        assert!(seen.lock().unwrap().is_empty());

        // Retried with one: both artifacts and the run are uploaded, once.
        let sent = research
            .execute_with_sync_bearer("alice", req(), None, || Some("token".to_string()))
            .await
            .unwrap();
        assert!(sent.cloud_synced);
        assert_eq!(sent.error, None);
        assert_eq!(sent.started_at, first.started_at);
        server.await.unwrap();
        let hits = seen.lock().unwrap().clone();
        assert_eq!(hits.len(), 3);
        assert!(hits[..2].iter().all(|h| h.starts_with("POST /v1/research/artifacts ")));
        assert!(hits[2].starts_with("POST /v1/research/runs "));

        // Uploaded: the saved bytes are gone, and a further retry resolves no credential and
        // sends nothing.
        assert_eq!(pending_rows(&research), 0);
        let last = research
            .execute_with_sync_bearer("alice", req(), None, || panic!("already uploaded"))
            .await
            .unwrap();
        assert!(last.cloud_synced);
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert_eq!(executions(&ws), 1);
    }

    #[tokio::test]
    async fn a_failed_run_keeps_its_upload_for_the_retry() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let research = research_in(dir.path());
        let req = || request(Some("attempt-bad"), &ws, json!({"command": "exit 3", "sync_cloud": true}));

        let failed = research.execute_with_sync_bearer("alice", req(), None, || None).await.unwrap();
        assert_eq!(failed.status, "faulted");
        assert_eq!(pending_rows(&research), 1);
        let kept = research.pending(&failed).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, failed.artifacts[0]);

        // Saved bytes that do not match the artifacts are refused, never uploaded.
        research
            .with_db(|db| {
                db.execute("UPDATE research_pending SET content = x'00'", [])
                    .map_err(io::Error::other)
            })
            .unwrap();
        let broken = research
            .execute_with_sync_bearer("alice", req(), None, || panic!("must not upload"))
            .await;
        assert!(matches!(broken, Err(ref e) if e.kind() == io::ErrorKind::InvalidData));
    }
}
