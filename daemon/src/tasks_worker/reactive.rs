// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Transport signals are hints. Only the authenticated claim can grant a lease.
use super::{TasksWorker, ENGINE_API, JOBS_NS};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::Notify;

/// One deadline per local queue. On a due wake, the claim returns the next
/// not-before or lease expiry, including jobs scheduled during a disconnect.
#[derive(Default)]
pub(super) struct Deadlines {
    due: Mutex<BTreeMap<String, Instant>>,
    changed: Notify,
}

impl Deadlines {
    pub(super) fn arm(&self, queue: &str, after: Duration) {
        let Some(at) = Instant::now().checked_add(after) else {
            return;
        };
        let mut times = self.due.lock().unwrap();
        if times.get(queue).is_some_and(|t| *t <= at) {
            return;
        }
        times.insert(queue.to_owned(), at);
        drop(times);
        self.changed.notify_one();
    }

    pub(super) async fn wait(&self) {
        loop {
            let next = self.due.lock().unwrap().values().min().copied();
            let Some(at) = next else {
                self.changed.notified().await;
                continue;
            };
            tokio::select! {
                _ = self.changed.notified() => continue,
                _ = tokio::time::sleep_until(at.into()) => {
                    let now = Instant::now();
                    self.due.lock().unwrap().retain(|_,t| *t > now);
                    return;
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct Signal<'a> {
    kind: &'a str,
    namespace: &'a str,
    #[serde(default)]
    #[serde(borrow)]
    data: Option<Hints<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hints<'a> {
    task_queue: Option<&'a str>,
    not_before: Option<&'a str>,
}

#[derive(Debug, PartialEq)]
enum Wake<'a> {
    Now,
    Later(&'a str, Duration),
}

fn classify<'a>(kind: &str, raw: &'a [u8], queues: &[String], now: SystemTime) -> Option<Wake<'a>> {
    if !matches!(
        kind,
        "activity.scheduled"
            | "activity.deferred"
            | "activity.retrying"
            | "activity.timedout"
            | "workflow.started"
            | "schedule.triggered"
    ) {
        return None;
    }
    let ev: Signal<'_> = serde_json::from_slice(raw).ok()?;
    if ev.kind != kind || ev.namespace != JOBS_NS {
        return None;
    }
    // Old replicas relay only identifiers. They can wake a claim, but a queue
    // provided by a new replica must be one we actually serve.
    let queue = ev.data.as_ref().and_then(|v| v.task_queue).unwrap_or("");
    if !queue.is_empty() && !queues.iter().any(|q| q == queue) {
        return None;
    }
    if let Some(t) = ev
        .data
        .and_then(|v| v.not_before)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    {
        if let Ok(d) = SystemTime::from(t).duration_since(now) {
            if !d.is_zero() {
                return Some(Wake::Later(queue, d));
            }
        }
    }
    Some(Wake::Now)
}

// The server sends one JSON value per SSE frame. Bound even an unfinished
// line. Killing an oversized stream forces a fresh authoritative snapshot.
const FRAME_LIMIT: usize = 1 << 20;
fn consume(mut r: impl BufRead, mut handle: impl FnMut(&str, &[u8]) -> bool) -> io::Result<()> {
    let mut line = Vec::new();
    let mut event = String::new();
    let mut data = Vec::new();
    let mut size = 0usize;
    loop {
        let part = r.fill_buf()?;
        if part.is_empty() {
            return Ok(());
        }
        let n = part
            .iter()
            .position(|x| *x == b'\n')
            .map_or(part.len(), |x| x + 1);
        size += n;
        if size > FRAME_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "workflow frame too long",
            ));
        }
        line.extend_from_slice(&part[..n]);
        r.consume(n);
        if line.last() != Some(&b'\n') {
            continue;
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            if !handle(&event, &data) {
                return Ok(());
            }
            event.clear();
            data.clear();
            size = 0;
        } else if let Some(v) = line.strip_prefix(b"event:") {
            event = std::str::from_utf8(v).unwrap_or_default().trim().to_owned();
        } else if let Some(v) = line.strip_prefix(b"data:") {
            if !data.is_empty() {
                data.push(b'\n');
            }
            data.extend_from_slice(v.strip_prefix(b" ").unwrap_or(v));
        }
        line.clear();
    }
}

impl TasksWorker {
    pub(super) fn spawn_sse_listener(self: &Arc<Self>) {
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("hanzod-tasks-sse".into())
            .spawn(move || {
                // Idle timeout resets on server comments. No absolute 300s
                // lifetime, so healthy connections survive an entire campaign.
                let agent = ureq::AgentBuilder::new()
                    .timeout_connect(Duration::from_secs(8))
                    .timeout_write(Duration::from_secs(8))
                    .timeout_read(Duration::from_secs(180))
                    .redirects(0)
                    .build();
                let mut failures = 0u32;
                while me.wait_for_link() {
                    let cfg = me.cfg.lock().unwrap().clone();
                    let Some(tok) = cfg.enabled.then(|| me.active_token()).flatten() else {
                        me.unlinked(cfg.enabled.then(|| "identity_required".into()));
                        me.wake();
                        continue;
                    };
                    let url = format!(
                        "{}{ENGINE_API}/events?namespace={JOBS_NS}&view=signals",
                        cfg.cloud_api
                    );
                    if let Ok(resp) = agent
                        .get(&url)
                        .set("Authorization", &format!("Bearer {tok}"))
                        .set("Accept", "text/event-stream")
                        .set("Cache-Control", "no-cache")
                        .call()
                    {
                        if resp.status() == 200
                            && resp
                                .content_type()
                                .eq_ignore_ascii_case("text/event-stream")
                        {
                            let opened = Instant::now();
                            {
                                let current = me.cfg.lock().unwrap();
                                let mut state = me.state.lock().unwrap();
                                if !current.same_registration(&cfg) || !state.linked {
                                    continue;
                                }
                                state.sse_connected = true;
                            }
                            // Subscribe first, then reconcile jobs that raced the handshake.
                            me.wake();
                            let _ = consume(BufReader::new(resp.into_reader()), |kind, raw| {
                                if me.stopped.load(Ordering::Relaxed) {
                                    return false;
                                }
                                {
                                    let current = me.cfg.lock().unwrap();
                                    if !current.same_registration(&cfg)
                                        || !me.state.lock().unwrap().sse_connected
                                    {
                                        return false;
                                    }
                                }
                                if kind.is_empty()
                                    || matches!(
                                        kind,
                                        "activity.heartbeat"
                                            | "activity.started"
                                            | "activity.completed"
                                    )
                                {
                                    return true;
                                }
                                if let Some(wake) =
                                    classify(kind, raw, &me.claim_queues(), SystemTime::now())
                                {
                                    me.metrics.sse_events.fetch_add(1, Ordering::Relaxed);
                                    match wake {
                                        Wake::Now => me.wake(),
                                        Wake::Later(queue, after) => me.deadlines.arm(queue, after),
                                    }
                                }
                                true
                            });
                            me.state.lock().unwrap().sse_connected = false;
                            if opened.elapsed() >= Duration::from_secs(30) {
                                failures = 0;
                            }
                        }
                    }
                    if !me.stopped.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500 << failures.min(6)));
                        failures = failures.saturating_add(1);
                    }
                }
            })
            .ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const JOB: &str = "activity.deferred";
    #[test]
    fn scoped_ready_events_are_hints_only() {
        let now = SystemTime::UNIX_EPOCH;
        let queues = vec!["queue:mine.p4".to_string()];
        let msg = r#"{"kind":"activity.deferred","namespace":"gpu-jobs","data":{"taskQueue":"queue:mine.p4","notBefore":"1970-01-01T00:00:02.125Z"}}"#;
        assert_eq!(
            classify(JOB, msg.as_bytes(), &queues, now),
            Some(Wake::Later("queue:mine.p4", Duration::from_millis(2125)))
        );
        assert_eq!(
            classify(JOB, msg.as_bytes(), &queues, now + Duration::from_secs(3)),
            Some(Wake::Now)
        );
        for bad in [
            msg.replace("mine", "peer"),
            msg.replace("gpu-jobs", "fleet"),
            msg.replace("deferred", "failed"),
        ] {
            assert_eq!(classify(JOB, bad.as_bytes(), &queues, now), None);
        }
        let legacy = br#"{"kind":"activity.deferred","namespace":"gpu-jobs"}"#;
        assert_eq!(classify(JOB, legacy, &queues, now), Some(Wake::Now));
        assert_eq!(classify("activity.heartbeat", legacy, &queues, now), None);
    }
    #[test]
    fn fragmented_sse_wakes_only_on_complete_frames() {
        let bytes=b": hello\n\nevent: activity.scheduled\r\ndata: {\"kind\":\"activity.scheduled\",\r\ndata: \"namespace\":\"gpu-jobs\"}\r\n\r\nevent: activity.scheduled\ndata: incomplete";
        let mut wakes = 0;
        consume(BufReader::with_capacity(2, &bytes[..]), |kind, raw| {
            if classify(kind, raw, &[], SystemTime::now()).is_some() {
                wakes += 1
            }
            true
        })
        .unwrap();
        assert_eq!(wakes, 1);
        let huge = vec![b'x'; FRAME_LIMIT + 1];
        assert!(consume(&huge[..], |_, _| panic!()).is_err());
    }
    #[tokio::test]
    async fn deferred_deadlines_coalesce_without_repeating() {
        let due = Deadlines::default();
        due.arm("q", Duration::from_secs(30));
        due.arm("q", Duration::from_millis(20));
        due.arm("q", Duration::from_secs(50));
        assert_eq!(due.due.lock().unwrap().len(), 1);
        tokio::time::timeout(Duration::from_secs(1), due.wait())
            .await
            .unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(60), due.wait())
            .await
            .is_err());
    }
}
