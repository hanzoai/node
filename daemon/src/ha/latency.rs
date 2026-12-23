// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! How long the datastore member takes to do what it is asked: commit a batch
//! to its own log, persist a term, send an append to each other member and
//! hear a heartbeat back from each. A histogram per series, quantiles over the
//! last minute, and a count of why the writer claimed a new term.
//!
//! Members are the configured ones only: a series per member is a series per
//! configured peer, never per sender.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// One observation above this is logged.
pub const SLOW: Duration = Duration::from_millis(250);

/// Upper bounds of the buckets, in microseconds. One more bucket past the
/// last counts the rest.
const BOUNDS_US: [u64; 15] = [
    500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    2_500_000, 5_000_000, 10_000_000, 30_000_000,
];
const BUCKETS: usize = BOUNDS_US.len() + 1;

/// A commit or a term that takes longer than this is a stall.
const STALL: Duration = Duration::from_secs(1);
/// This many stalls in the last minute make the member slow.
const STALLS: u64 = 3;
/// A slow member stays slow this long after its last stall: handing the role
/// back and forth costs a pause each time.
const HOLD: Duration = Duration::from_secs(300);
/// A commit or a term write that has run this long without returning makes
/// the member slow at once: waiting for it to end, to count it as a stall,
/// would leave the group behind a member that may never answer.
const HUNG: Duration = Duration::from_secs(5);
/// The file in the data directory that carries a hold across a restart: the
/// moment it ends, in seconds since the epoch. A restart does not cure a disk.
const HOLD_FILE: &str = "slow";
/// How often the file is written while the hold is renewed.
const HOLD_SAVE: Duration = Duration::from_secs(30);

/// The span the quantiles are read over: this many seconds and the same again
/// before it.
const WINDOW: Duration = Duration::from_secs(30);

fn save_hold(path: &Path, ends: u64) {
    let _ = std::fs::write(path, ends.to_string());
}

/// When the hold in `path` ends, as an `Instant`, if it is still on. What is
/// read is a number of seconds and at most 32 bytes of it; the time left is
/// never more than `HOLD`, so a clock that was wrong when it was written
/// cannot hold a member out of the role.
fn held_until(path: &Path, wall: SystemTime, now: Instant) -> Option<Instant> {
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(32).read_to_string(&mut text).ok()?;
    let ends: u64 = text.trim().parse().ok()?;
    let left = ends.checked_sub(wall.duration_since(UNIX_EPOCH).ok()?.as_secs())?;
    (left > 0).then(|| now + Duration::from_secs(left).min(HOLD))
}

fn bucket_of(d: Duration) -> usize {
    let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
    BOUNDS_US.iter().position(|b| us <= *b).unwrap_or(BUCKETS - 1)
}

struct Counts {
    total: [u64; BUCKETS],
    sum_us: u64,
    /// The current window and the one before it.
    recent: [[u64; BUCKETS]; 2],
    /// Number of windows since `since` that `recent[0]` belongs to.
    window: u64,
}

pub struct Histogram {
    since: Instant,
    counts: Mutex<Counts>,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            counts: Mutex::new(Counts {
                total: [0; BUCKETS],
                sum_us: 0,
                recent: [[0; BUCKETS]; 2],
                window: 0,
            }),
        }
    }
}

impl Histogram {
    pub fn observe(&self, d: Duration) {
        self.observe_at(d, Instant::now());
    }

    fn observe_at(&self, d: Duration, now: Instant) {
        let b = bucket_of(d);
        let mut c = self.counts.lock().unwrap();
        roll(&mut c, self.window_at(now));
        c.total[b] += 1;
        c.recent[0][b] += 1;
        c.sum_us = c.sum_us.saturating_add(u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
    }

    fn window_at(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.since).as_secs() / WINDOW.as_secs()
    }

    /// How many observations in the last minute took longer than `bound`, a
    /// bucket bound.
    fn over(&self, bound: Duration, now: Instant) -> u64 {
        let us = u64::try_from(bound.as_micros()).unwrap_or(u64::MAX);
        let first = BOUNDS_US.iter().position(|b| *b >= us).map_or(BUCKETS - 1, |p| p + 1);
        let mut c = self.counts.lock().unwrap();
        roll(&mut c, self.window_at(now));
        c.recent.iter().flat_map(|w| w[first..].iter()).sum()
    }

    /// The upper bound of the bucket holding the `q`-th observation of the
    /// last minute, or none when there was none. Past the last bound it is
    /// that bound: the member took at least that long.
    pub fn quantile(&self, q: f64) -> Option<Duration> {
        self.quantile_at(q, Instant::now())
    }

    fn quantile_at(&self, q: f64, now: Instant) -> Option<Duration> {
        let mut c = self.counts.lock().unwrap();
        roll(&mut c, self.window_at(now));
        let n: u64 = c.recent.iter().flatten().sum();
        if n == 0 {
            return None;
        }
        let rank = ((q.clamp(0.0, 1.0) * n as f64).ceil() as u64).max(1);
        let mut seen = 0u64;
        for b in 0..BUCKETS {
            seen += c.recent[0][b] + c.recent[1][b];
            if seen >= rank {
                return Some(Duration::from_micros(BOUNDS_US[b.min(BOUNDS_US.len() - 1)]));
            }
        }
        None
    }

    fn snapshot(&self) -> ([u64; BUCKETS], u64) {
        let c = self.counts.lock().unwrap();
        (c.total, c.sum_us)
    }
}

/// Moves the windows on to `now`: one step is the current becoming the
/// previous, more than one leaves both empty.
fn roll(c: &mut Counts, now: u64) {
    if now <= c.window {
        return;
    }
    c.recent[1] = if now == c.window + 1 { c.recent[0] } else { [0; BUCKETS] };
    c.recent[0] = [0; BUCKETS];
    c.window = now;
}

/// Why the writer will claim a new term before its next write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Claim {
    /// A batch did not commit: too few members acknowledged it in time, or
    /// the store moved under it.
    Write,
    /// A member answered with a higher term.
    Stale,
    /// A read learned a higher term from the members.
    Read,
    /// Writes resumed after a storage failure.
    Recovered,
    /// A certificate was not reached.
    Uncertified,
    /// The first claim after this member became the writer.
    Elected,
}

impl Claim {
    const ALL: [Claim; 6] = [
        Claim::Write,
        Claim::Stale,
        Claim::Read,
        Claim::Recovered,
        Claim::Uncertified,
        Claim::Elected,
    ];

    fn name(self) -> &'static str {
        match self {
            Claim::Write => "write",
            Claim::Stale => "stale",
            Claim::Read => "read",
            Claim::Recovered => "recovered",
            Claim::Uncertified => "uncertified",
            Claim::Elected => "elected",
        }
    }
}

/// Why a write did not go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refusal {
    /// Too few members were seen alive for this one to be the writer.
    Quorum,
    /// This member could not catch up to what the others hold.
    Catchup,
    /// A batch did not commit.
    Batch,
}

impl Refusal {
    const ALL: [Refusal; 3] = [Refusal::Quorum, Refusal::Catchup, Refusal::Batch];

    fn name(self) -> &'static str {
        match self {
            Refusal::Quorum => "quorum",
            Refusal::Catchup => "catchup",
            Refusal::Batch => "batch",
        }
    }
}

/// A commit or a term write to this member's own disk that has started. It is counted as
/// running until this is dropped, so a commit that never returns shows.
pub struct Pending<'a> {
    latency: &'a Latency,
    id: u64,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.latency.pending.lock().unwrap().remove(&self.id);
    }
}

#[derive(Default)]
pub struct Latency {
    /// The member these series belong to: every exported point carries it, so
    /// an alert can say which datastore member it is about.
    node: String,
    /// Local commit of a batch to this member's own log.
    pub commit: Histogram,
    /// Persisting a term or a vote.
    pub term: Histogram,
    /// An append to each member and its answer, seen by the writer.
    replicate: Mutex<BTreeMap<String, Arc<Histogram>>>,
    /// A heartbeat to each member and its answer.
    heartbeat: Mutex<BTreeMap<String, Arc<Histogram>>>,
    claims: Mutex<BTreeMap<Claim, u64>>,
    refusals: Mutex<BTreeMap<Refusal, u64>>,
    /// Commits to this member's own log that have started and not finished.
    pending: Mutex<BTreeMap<u64, Instant>>,
    pending_ids: AtomicU64,
    changes: Mutex<u64>,
    slow_until: Mutex<Option<Instant>>,
    /// Where the hold is kept across a restart, and when it was last written.
    hold_file: Option<PathBuf>,
    hold_saved: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Latency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Latency")
    }
}

impl Latency {
    /// The series of the member `node`.
    pub fn named(node: &str) -> Self {
        Self { node: node.to_string(), ..Self::default() }
    }

    /// The series of the member `node`, which keeps its hold in `dir`: a
    /// member that was slow when it stopped is slow again for what was left
    /// of the hold, never longer than `HOLD`. A file that is missing, cannot
    /// be read or is not a time in the future asks nothing.
    pub fn open(node: &str, dir: &Path) -> Self {
        let path = dir.join(HOLD_FILE);
        let held = held_until(&path, SystemTime::now(), Instant::now());
        Self {
            node: node.to_string(),
            slow_until: Mutex::new(held),
            hold_file: Some(path),
            ..Self::default()
        }
    }

    pub fn replicate(&self, member: &str) -> Arc<Histogram> {
        series(&self.replicate, member)
    }

    pub fn heartbeat(&self, member: &str) -> Arc<Histogram> {
        series(&self.heartbeat, member)
    }

    /// True while this member's own commits stall: `STALLS` of them above
    /// `STALL` in the last minute, and for `HOLD` after the last such minute.
    pub fn slow(&self) -> bool {
        self.slow_at(Instant::now())
    }

    fn slow_at(&self, now: Instant) -> bool {
        let stalls = self.commit.over(STALL, now) + self.term.over(STALL, now);
        let hung = self.oldest_pending_at(now) >= HUNG;
        let mut until = self.slow_until.lock().unwrap();
        if stalls >= STALLS || hung {
            *until = Some(now + HOLD);
            self.keep(now);
        }
        until.is_some_and(|u| now < u)
    }

    /// Writes the end of the hold to the data directory, on a thread of its
    /// own (the disk is the one that stalls) and at most every `HOLD_SAVE`.
    fn keep(&self, now: Instant) {
        let Some(path) = self.hold_file.clone() else { return };
        let mut saved = self.hold_saved.lock().unwrap();
        if saved.is_some_and(|t| now.saturating_duration_since(t) < HOLD_SAVE) {
            return;
        }
        *saved = Some(now);
        let ends = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() + HOLD;
        drop(crate::proc::on_thread("quasar-hold", move || save_hold(&path, ends.as_secs())));
    }

    pub fn claim(&self, why: Claim) {
        *self.claims.lock().unwrap().entry(why).or_insert(0) += 1;
    }

    pub fn refused(&self, why: Refusal) {
        *self.refusals.lock().unwrap().entry(why).or_insert(0) += 1;
    }

    /// Marks a commit or a term write as running until the guard is dropped.
    pub fn begin(&self) -> Pending<'_> {
        let id = self.pending_ids.fetch_add(1, Ordering::Relaxed);
        self.pending.lock().unwrap().insert(id, Instant::now());
        Pending { latency: self, id }
    }

    /// How long the oldest commit or term write that has not returned has been running, zero when none is.
    pub fn oldest_pending(&self) -> Duration {
        self.oldest_pending_at(Instant::now())
    }

    fn oldest_pending_at(&self, now: Instant) -> Duration {
        let pending = self.pending.lock().unwrap();
        pending.values().map(|s| now.saturating_duration_since(*s)).max().unwrap_or_default()
    }

    /// Every reason with how often it happened, none included as zero: a
    /// counter that appears at its first event hides that event from `increase`.
    fn claim_counts(&self) -> Vec<(&'static str, u64)> {
        let c = self.claims.lock().unwrap();
        Claim::ALL.iter().map(|w| (w.name(), c.get(w).copied().unwrap_or(0))).collect()
    }

    fn refusal_counts(&self) -> Vec<(&'static str, u64)> {
        let r = self.refusals.lock().unwrap();
        Refusal::ALL.iter().map(|w| (w.name(), r.get(w).copied().unwrap_or(0))).collect()
    }

    pub fn writer_changed(&self) {
        *self.changes.lock().unwrap() += 1;
    }

    /// p50 and p99 of the last minute of every series, in milliseconds, for
    /// the health report.
    pub fn summary(&self) -> serde_json::Value {
        let q = |h: &Histogram| {
            serde_json::json!({
                "p50_ms": h.quantile(0.5).map(|d| d.as_secs_f64() * 1000.0),
                "p99_ms": h.quantile(0.99).map(|d| d.as_secs_f64() * 1000.0),
            })
        };
        let per = |m: &Mutex<BTreeMap<String, Arc<Histogram>>>| {
            m.lock()
                .unwrap()
                .iter()
                .map(|(id, h)| (id.clone(), q(h)))
                .collect::<serde_json::Map<_, _>>()
        };
        let count = |v: Vec<(&'static str, u64)>| {
            v.into_iter()
                .map(|(k, n)| (k.to_string(), serde_json::json!(n)))
                .collect::<serde_json::Map<_, _>>()
        };
        let claims = count(self.claim_counts());
        let refused = count(self.refusal_counts());
        let changes = *self.changes.lock().unwrap();
        serde_json::json!({
            "commit": q(&self.commit),
            "term": q(&self.term),
            "replicate": per(&self.replicate),
            "heartbeat": per(&self.heartbeat),
            "claims": claims,
            "refused": refused,
            "oldest_commit_ms": self.oldest_pending().as_secs_f64() * 1000.0,
            "writer_changes": changes,
        })
    }

    /// The series in the Prometheus text format.
    pub fn exposition(&self) -> String {
        let mut out = String::new();
        histogram_text(&mut out, "hanzo_ha_commit_seconds", None, &self.commit);
        histogram_text(&mut out, "hanzo_ha_term_persist_seconds", None, &self.term);
        for (name, m) in [
            ("hanzo_ha_replicate_seconds", &self.replicate),
            ("hanzo_ha_heartbeat_seconds", &self.heartbeat),
        ] {
            for (id, h) in m.lock().unwrap().iter() {
                histogram_text(&mut out, name, Some(id), h);
            }
        }
        out.push_str("# TYPE hanzo_ha_term_claims_total counter\n");
        for (why, n) in self.claim_counts() {
            out.push_str(&format!("hanzo_ha_term_claims_total{{reason=\"{why}\"}} {n}\n"));
        }
        out.push_str("# TYPE hanzo_ha_write_refused_total counter\n");
        for (why, n) in self.refusal_counts() {
            out.push_str(&format!("hanzo_ha_write_refused_total{{reason=\"{why}\"}} {n}\n"));
        }
        out.push_str(&format!(
            "# TYPE hanzo_ha_commit_inflight_seconds gauge\nhanzo_ha_commit_inflight_seconds {}\n",
            self.oldest_pending().as_secs_f64()
        ));
        out.push_str(&format!(
            "# TYPE hanzo_ha_writer_changes_total counter\nhanzo_ha_writer_changes_total {}\n",
            *self.changes.lock().unwrap()
        ));
        out
    }

    /// The same series for the observability collector: a histogram per
    /// series, labelled by member where it has one.
    pub fn families(&self) -> Vec<hanzo_o11y::wire::MetricFamily> {
        use hanzo_o11y::wire::{Bucket, Metric, MetricFamily};
        let point = |member: Option<&str>, h: &Histogram| {
            let (counts, sum_us) = h.snapshot();
            let mut seen = 0u64;
            let mut buckets = Vec::with_capacity(BUCKETS);
            for (i, c) in counts.iter().enumerate() {
                seen += c;
                // The last bucket, the rest, has no bound to name: the sample
                // count carries it.
                if let Some(b) = BOUNDS_US.get(i) {
                    buckets.push(Bucket { upper_bound: *b as f64 / 1e6, cumulative_count: seen });
                }
            }
            Metric {
                labels: std::iter::once(("node".to_string(), self.node.clone()))
                    .chain(member.map(|m| ("member".to_string(), m.to_string())))
                    .collect(),
                sample_count: Some(seen),
                sample_sum: Some(sum_us as f64 / 1e6),
                buckets,
                ..Default::default()
            }
        };
        let family = |name: &str, help: &str, metrics: Vec<Metric>| MetricFamily {
            name: name.into(),
            help: help.into(),
            metric_type: "histogram".into(),
            metrics,
        };
        let per = |m: &Mutex<BTreeMap<String, Arc<Histogram>>>| {
            m.lock()
                .unwrap()
                .iter()
                .map(|(id, h)| point(Some(id), h))
                .collect::<Vec<_>>()
        };
        let mut out = vec![
            family(
                "hanzo_ha_commit_seconds",
                "Time to commit a batch to this member's own log",
                vec![point(None, &self.commit)],
            ),
            family(
                "hanzo_ha_term_persist_seconds",
                "Time to persist a term or a vote",
                vec![point(None, &self.term)],
            ),
            family(
                "hanzo_ha_replicate_seconds",
                "Time for an append to a member and its answer",
                per(&self.replicate),
            ),
            family(
                "hanzo_ha_heartbeat_seconds",
                "Time for a heartbeat to a member and its answer",
                per(&self.heartbeat),
            ),
        ];
        out.retain(|f| !f.metrics.is_empty());
        let by_reason = |name: &str, help: &str, counts: Vec<(&'static str, u64)>| MetricFamily {
            name: name.into(),
            help: help.into(),
            metric_type: "counter".into(),
            metrics: counts
                .into_iter()
                .map(|(why, n)| Metric {
                    labels: BTreeMap::from([
                        ("node".to_string(), self.node.clone()),
                        ("reason".to_string(), why.to_string()),
                    ]),
                    value: Some(n as f64),
                    ..Default::default()
                })
                .collect(),
        };
        out.push(by_reason("hanzo_ha_term_claims_total", "Terms the writer claimed, by reason", self.claim_counts()));
        out.push(by_reason(
            "hanzo_ha_write_refused_total",
            "Writes this member did not carry through, by reason",
            self.refusal_counts(),
        ));
        out.push(MetricFamily {
            name: "hanzo_ha_commit_inflight_seconds".into(),
            help: "How long the oldest commit or term write to this member's own disk that has not returned has been running".into(),
            metric_type: "gauge".into(),
            metrics: vec![Metric {
                labels: BTreeMap::from([("node".to_string(), self.node.clone())]),
                value: Some(self.oldest_pending().as_secs_f64()),
                ..Default::default()
            }],
        });
        out.push(MetricFamily {
            name: "hanzo_ha_writer_changes_total".into(),
            help: "Times the member that holds the writer role changed".into(),
            metric_type: "counter".into(),
            metrics: vec![Metric {
                labels: BTreeMap::from([("node".to_string(), self.node.clone())]),
                value: Some(*self.changes.lock().unwrap() as f64),
                ..Default::default()
            }],
        });
        out
    }
}

/// How often the series go to the collector.
const EXPORT_EVERY: Duration = Duration::from_secs(15);

/// Sends the series to the observability collector until the member that
/// holds them is dropped. Nothing is sent where there is no collector.
pub fn export(latency: std::sync::Weak<Latency>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPORT_EVERY);
        loop {
            tick.tick().await;
            let Some(l) = latency.upgrade() else { return };
            for family in l.families() {
                hanzo_o11y::emit_metric(family);
            }
        }
    })
}

fn series(m: &Mutex<BTreeMap<String, Arc<Histogram>>>, member: &str) -> Arc<Histogram> {
    Arc::clone(m.lock().unwrap().entry(member.to_string()).or_default())
}

fn histogram_text(out: &mut String, name: &str, member: Option<&str>, h: &Histogram) {
    let (counts, sum_us) = h.snapshot();
    let label = member.map(|m| format!("member=\"{m}\",")).unwrap_or_default();
    if member.is_none() || !out.contains(&format!("# TYPE {name} ")) {
        out.push_str(&format!("# TYPE {name} histogram\n"));
    }
    let mut seen = 0u64;
    for (i, c) in counts.iter().enumerate() {
        seen += c;
        match BOUNDS_US.get(i) {
            Some(b) => out.push_str(&format!(
                "{name}_bucket{{{label}le=\"{}\"}} {seen}\n",
                *b as f64 / 1e6
            )),
            None => out.push_str(&format!("{name}_bucket{{{label}le=\"+Inf\"}} {seen}\n")),
        }
    }
    let tag = member.map(|m| format!("{{member=\"{m}\"}}")).unwrap_or_default();
    out.push_str(&format!("{name}_sum{tag} {}\n", sum_us as f64 / 1e6));
    out.push_str(&format!("{name}_count{tag} {seen}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_quantile_is_the_bound_of_the_bucket_the_observation_falls_in() {
        let h = Histogram::default();
        assert_eq!(h.quantile(0.5), None);
        for _ in 0..98 {
            h.observe(ms(3));
        }
        h.observe(ms(700));
        h.observe(ms(40_000));
        assert_eq!(h.quantile(0.5), Some(ms(5)));
        assert_eq!(h.quantile(0.99), Some(Duration::from_micros(1_000_000)));
        assert_eq!(h.quantile(1.0), Some(Duration::from_micros(30_000_000)));
    }

    #[test]
    fn what_happened_more_than_a_minute_ago_is_not_in_the_quantile() {
        let h = Histogram::default();
        let t0 = h.since;
        h.observe_at(ms(4_000), t0);
        assert_eq!(h.quantile_at(0.99, t0), Some(ms(5_000)));
        // One window on it is still the previous window.
        assert_eq!(h.quantile_at(0.99, t0 + WINDOW), Some(ms(5_000)));
        // Two windows on it is gone, though the counts it left stay.
        h.observe_at(ms(2), t0 + WINDOW * 2);
        assert_eq!(h.quantile_at(0.99, t0 + WINDOW * 2), Some(ms(2) + Duration::from_micros(500)));
        assert_eq!(h.snapshot().0.iter().sum::<u64>(), 2);
    }

    #[test]
    fn a_member_is_slow_after_three_stalls_in_a_minute_and_for_a_while_after() {
        let l = Latency::default();
        let t0 = l.commit.since;
        // Two stalls and a quick commit are not enough, nor are slow ones under a second.
        l.commit.observe_at(ms(3_000), t0);
        l.term.observe_at(ms(1_500), t0);
        l.commit.observe_at(ms(900), t0);
        assert!(!l.slow_at(t0));
        // The third stall, from either series, makes it slow.
        l.commit.observe_at(ms(2_000), t0 + Duration::from_secs(1));
        assert!(l.slow_at(t0 + Duration::from_secs(1)));
        // The stalls leave the minute and the member stays slow for the hold.
        let later = t0 + WINDOW * 3;
        assert!(l.slow_at(later));
        assert!(l.slow_at(t0 + Duration::from_secs(1) + HOLD - Duration::from_secs(1)));
        assert!(!l.slow_at(t0 + Duration::from_secs(1) + HOLD + Duration::from_secs(1)));
    }

    #[test]
    fn the_text_has_a_cumulative_bucket_per_bound_a_sum_and_a_count() {
        let l = Latency::default();
        l.commit.observe(ms(3));
        l.commit.observe(ms(300));
        l.replicate("evo").observe(ms(1));
        l.replicate("van").observe(ms(9));
        l.claim(Claim::Write);
        l.claim(Claim::Write);
        l.claim(Claim::Stale);
        let t = l.exposition();
        assert!(t.contains("hanzo_ha_commit_seconds_bucket{le=\"0.005\"} 1\n"), "{t}");
        assert!(t.contains("hanzo_ha_commit_seconds_bucket{le=\"0.5\"} 2\n"), "{t}");
        assert!(t.contains("hanzo_ha_commit_seconds_bucket{le=\"+Inf\"} 2\n"), "{t}");
        assert!(t.contains("hanzo_ha_commit_seconds_count 2\n"), "{t}");
        assert!(t.contains("hanzo_ha_replicate_seconds_bucket{member=\"evo\",le=\"0.001\"} 1\n"), "{t}");
        assert!(t.contains("hanzo_ha_replicate_seconds_count{member=\"van\"} 1\n"), "{t}");
        assert_eq!(t.matches("# TYPE hanzo_ha_replicate_seconds histogram").count(), 1, "{t}");
        assert!(t.contains("hanzo_ha_term_claims_total{reason=\"write\"} 2\n"), "{t}");
        assert!(t.contains("hanzo_ha_term_claims_total{reason=\"stale\"} 1\n"), "{t}");
    }

    #[test]
    fn the_summary_names_a_member_by_its_id_and_a_claim_by_its_reason() {
        let l = Latency::default();
        l.heartbeat("evo").observe(ms(2));
        l.claim(Claim::Read);
        l.writer_changed();
        let s = l.summary();
        assert_eq!(s["heartbeat"]["evo"]["p99_ms"], serde_json::json!(2.5));
        assert_eq!(s["claims"]["read"], serde_json::json!(1));
        assert_eq!(s["claims"]["write"], serde_json::json!(0));
        assert_eq!(s["refused"]["quorum"], serde_json::json!(0));
        assert_eq!(s["writer_changes"], serde_json::json!(1));
        assert!(s["commit"]["p50_ms"].is_null());
    }

    #[test]
    fn the_collector_families_leave_out_a_series_nobody_has_observed() {
        let l = Latency::default();
        assert!(l.families().iter().all(|f| !f.metrics.is_empty()));
        l.commit.observe(ms(3));
        l.replicate("evo").observe(ms(3));
        let names: Vec<_> = l.families().into_iter().map(|f| f.name).collect();
        assert!(names.contains(&"hanzo_ha_commit_seconds".to_string()));
        assert!(names.contains(&"hanzo_ha_replicate_seconds".to_string()));
        assert!(!names.contains(&"hanzo_ha_heartbeat_seconds".to_string()));
    }
    #[test]
    fn a_commit_that_has_run_five_seconds_makes_the_member_slow_at_once() {
        let l = Latency::default();
        let t0 = Instant::now();
        let running = l.begin();
        let second = Duration::from_secs(1);
        // Nothing has stalled yet: it has not ended, so nothing is in the minute.
        assert!(!l.slow_at(t0 + HUNG - second));
        assert!(l.slow_at(t0 + HUNG + second));
        // It ending leaves the hold, which runs out like any other.
        drop(running);
        assert!(l.slow_at(t0 + HUNG + HOLD - second));
        assert!(!l.slow_at(t0 + HUNG + HOLD + second * 3));
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn a_hold_is_read_back_for_what_is_left_of_it_and_never_for_more_than_a_hold() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(HOLD_FILE);
        let now = Instant::now();
        let left = |text: &str| {
            std::fs::write(&path, text).unwrap();
            held_until(&path, at(1_000_000), now).map(|u| u.duration_since(now))
        };
        assert_eq!(left("1000100"), Some(Duration::from_secs(100)));
        // A clock that was wrong when it was written, or a file that was edited, holds for a hold at most.
        assert_eq!(left("9999999999"), Some(HOLD));
        assert_eq!(left("18446744073709551615"), Some(HOLD));
        // Over, not a number, too long, empty and missing ask nothing.
        assert_eq!(left("1000000"), None);
        assert_eq!(left("999999"), None);
        assert_eq!(left("soon"), None);
        assert_eq!(left("-5"), None);
        assert_eq!(left(&"9".repeat(4096)), None);
        assert_eq!(left(""), None);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(held_until(&path, at(1_000_000), now), None);
        // A directory where the file should be is not a hold either.
        std::fs::create_dir(&path).unwrap();
        assert_eq!(held_until(&path, at(1_000_000), now), None);
    }

    #[test]
    fn a_member_that_was_slow_when_it_stopped_is_slow_when_it_starts_again() {
        let dir = tempfile::tempdir().unwrap();
        let l = Latency::open("dgx", dir.path());
        assert!(!l.slow());
        let t0 = l.commit.since;
        for i in 0..3 {
            l.commit.observe_at(ms(2_000), t0 + Duration::from_secs(i));
        }
        assert!(l.slow_at(t0 + Duration::from_secs(3)));
        let path = dir.path().join(HOLD_FILE);
        for _ in 0..200 {
            if path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let again = Latency::open("dgx", dir.path());
        assert!(again.slow());
        // Another directory has no such hold.
        assert!(!Latency::open("dgx", tempfile::tempdir().unwrap().path()).slow());
    }

    #[test]
    fn a_commit_that_has_not_returned_is_counted_until_it_does() {
        let l = Latency::default();
        let t0 = Instant::now();
        assert_eq!(l.oldest_pending_at(t0), Duration::ZERO);
        let first = l.begin();
        let second = l.begin();
        let at = Instant::now() + Duration::from_secs(7);
        assert!(l.oldest_pending_at(at) >= Duration::from_secs(7));
        // The older one returning leaves the younger one running.
        drop(first);
        assert!(l.oldest_pending_at(at) >= Duration::from_secs(6));
        drop(second);
        assert_eq!(l.oldest_pending_at(at), Duration::ZERO);
        assert!(l.exposition().contains("hanzo_ha_commit_inflight_seconds 0\n"));
    }

    #[test]
    fn every_reason_is_exported_from_the_start_and_a_refusal_counts_by_its_reason() {
        let l = Latency::named("dgx");
        let by = |l: &Latency, name: &str, reason: &str| {
            l.families()
                .into_iter()
                .find(|f| f.name == name)
                .and_then(|f| f.metrics.into_iter().find(|m| m.labels.get("reason").is_some_and(|r| r == reason)))
                .and_then(|m| m.value)
        };
        for reason in ["write", "stale", "read", "recovered", "uncertified", "elected"] {
            assert_eq!(by(&l, "hanzo_ha_term_claims_total", reason), Some(0.0), "{reason}");
        }
        for reason in ["quorum", "catchup", "batch"] {
            assert_eq!(by(&l, "hanzo_ha_write_refused_total", reason), Some(0.0), "{reason}");
        }
        l.refused(Refusal::Quorum);
        l.refused(Refusal::Quorum);
        assert_eq!(by(&l, "hanzo_ha_write_refused_total", "quorum"), Some(2.0));
        assert!(l.exposition().contains("hanzo_ha_write_refused_total{reason=\"quorum\"} 2\n"));
    }

    #[test]
    fn the_last_bucket_is_not_sent_with_a_bound_the_collector_cannot_read() {
        let l = Latency::named("dgx");
        l.commit.observe(ms(60_000));
        let fam = l.families().into_iter().find(|f| f.name == "hanzo_ha_commit_seconds").unwrap();
        let m = &fam.metrics[0];
        assert!(m.buckets.iter().all(|b| b.upper_bound.is_finite()));
        assert_eq!(m.buckets.len(), BOUNDS_US.len());
        assert_eq!(m.sample_count, Some(1));
        assert_eq!(m.buckets.last().map(|b| b.cumulative_count), Some(0));
    }
}
