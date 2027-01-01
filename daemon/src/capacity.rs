// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Schedulable capacity: how much of this machine the schedulers may use.
//!
//! The policy is `node.capacity` in `<data>/hanzo/hanzod.json`:
//!
//! ```json
//! { "gpu": false, "cpus": 8, "memory_gib": 48,
//!   "windows": [ { "days": "mon-fri", "from": "22:00", "to": "07:00", "gpu": true } ] }
//! ```
//!
//! A field left out is the physical value. The first window active in local
//! time overrides the base field by field. A window whose `to` is not after its
//! `from` runs past midnight and belongs to the day it starts on; `from == to`
//! is the whole day. Effective capacity never exceeds the machine.
//!
//! Readers: the mesh card and fleet registration advertise effective capacity;
//! the task worker admits jobs against it and confines job processes to its
//! CPUs; the managed engine runs only while the GPU is on; memory admission
//! takes its memory as the ceiling.

use crate::tasks_worker::HardwareInventory;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;

const GIB: u64 = 1 << 30;
const MAX_WINDOWS: usize = 32;
const DAY_NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// What a machine has, or may schedule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub gpus: usize,
    pub cpus: usize,
    pub memory_bytes: u64,
}

impl Capacity {
    pub fn of(hw: &HardwareInventory) -> Self {
        Self {
            gpus: hw.gpus.len(),
            cpus: hw.cpus,
            memory_bytes: hw.memory_bytes,
        }
    }
}

/// The limits in force at one moment; `None` leaves the physical value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub gpu: Option<bool>,
    pub cpus: Option<u32>,
    pub memory_gib: Option<u32>,
}

impl Limits {
    /// The capacity these limits leave of `physical`. Memory the machine did not
    /// report (0) is taken from the limit as stated.
    pub fn apply(self, physical: Capacity) -> Capacity {
        Capacity {
            gpus: if self.gpu == Some(false) {
                0
            } else {
                physical.gpus
            },
            cpus: self
                .cpus
                .map_or(physical.cpus, |c| (c as usize).min(physical.cpus)),
            memory_bytes: self.memory_gib.map_or(physical.memory_bytes, |g| {
                let want = u64::from(g) * GIB;
                if physical.memory_bytes == 0 {
                    want
                } else {
                    want.min(physical.memory_bytes)
                }
            }),
        }
    }
}

/// One time window: on `days`, from `from` to `to` (`HH:MM`, local time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub days: String,
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gib: Option<u32>,
}

/// The stored policy: base limits and the windows that override them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gib: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<Window>,
}

/// A local time of week: `day` 0 is Monday, `minute` counts from midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    pub day: u8,
    pub minute: u16,
}

impl Clock {
    /// The machine's local time now.
    pub fn now() -> Self {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        #[cfg(unix)]
        let ok = !unsafe { libc::localtime_r(&secs, &mut tm) }.is_null();
        #[cfg(windows)]
        let ok = unsafe { libc::localtime_s(&mut tm, &secs) } == 0;
        if !ok {
            // No zone information: read the clock as UTC. 1970-01-01 was a Thursday.
            let s = secs as u64;
            return Self {
                day: ((s / 86_400 + 3) % 7) as u8,
                minute: ((s % 86_400) / 60) as u16,
            };
        }
        Self {
            day: ((tm.tm_wday + 6) % 7) as u8,
            minute: (tm.tm_hour * 60 + tm.tm_min) as u16,
        }
    }
}

/// A parsed window: a day mask (bit 0 = Monday) and minutes from midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    days: u8,
    from: u16,
    to: u16,
}

impl Span {
    fn contains(self, at: Clock) -> bool {
        let on = |d: u8| self.days & (1 << d) != 0;
        if self.from < self.to {
            on(at.day) && (self.from..self.to).contains(&at.minute)
        } else {
            (on(at.day) && at.minute >= self.from) || (on((at.day + 6) % 7) && at.minute < self.to)
        }
    }
}

fn day(name: &str) -> Result<u8, String> {
    DAY_NAMES
        .iter()
        .position(|d| name.eq_ignore_ascii_case(d))
        .map(|i| i as u8)
        .ok_or_else(|| format!("unknown day {name:?}: use mon, tue, wed, thu, fri, sat, sun"))
}

/// `daily`, or a comma list of days and ranges (`mon-fri`, `sat,sun`, `fri-mon`).
fn days(spec: &str) -> Result<u8, String> {
    let spec = spec.trim();
    if spec.eq_ignore_ascii_case("daily") {
        return Ok(0x7f);
    }
    let mut mask = 0u8;
    for item in spec.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(format!("days {spec:?} has an empty entry"));
        }
        match item.split_once('-') {
            Some((a, b)) => {
                let (mut d, end) = (day(a.trim())?, day(b.trim())?);
                loop {
                    mask |= 1 << d;
                    if d == end {
                        break;
                    }
                    d = (d + 1) % 7;
                }
            }
            None => mask |= 1 << day(item)?,
        }
    }
    Ok(mask)
}

/// `HH:MM`, 00:00 through 23:59.
fn minute(hhmm: &str) -> Result<u16, String> {
    let bad = || format!("time {hhmm:?} is not HH:MM (00:00-23:59)");
    let (h, m) = hhmm.trim().split_once(':').ok_or_else(bad)?;
    let (h, m): (u16, u16) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h > 23 || m > 59 {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

impl Window {
    fn span(&self) -> Result<Span, String> {
        Ok(Span {
            days: days(&self.days)?,
            from: minute(&self.from)?,
            to: minute(&self.to)?,
        })
    }
}

impl Policy {
    /// Every window parses and there are at most `MAX_WINDOWS`.
    pub fn validate(&self) -> Result<(), String> {
        if self.windows.len() > MAX_WINDOWS {
            return Err(format!("at most {MAX_WINDOWS} windows"));
        }
        for (i, w) in self.windows.iter().enumerate() {
            w.span().map_err(|e| format!("windows[{i}]: {e}"))?;
        }
        Ok(())
    }

    /// The limits at `at` and the index of the window that set them, if any.
    pub fn at(&self, at: Clock) -> (Limits, Option<usize>) {
        let base = Limits {
            gpu: self.gpu,
            cpus: self.cpus,
            memory_gib: self.memory_gib,
        };
        let active = self
            .windows
            .iter()
            .position(|w| w.span().is_ok_and(|s| s.contains(at)));
        match active {
            Some(i) => {
                let w = &self.windows[i];
                let limits = Limits {
                    gpu: w.gpu.or(base.gpu),
                    cpus: w.cpus.or(base.cpus),
                    memory_gib: w.memory_gib.or(base.memory_gib),
                };
                (limits, Some(i))
            }
            None => (base, None),
        }
    }
}

/// The stored policy: the default when none is set, `Err` naming what does not parse.
pub fn load() -> Result<Policy, String> {
    match crate::engine::config().pointer("/node/capacity") {
        None | Some(Value::Null) => Ok(Policy::default()),
        Some(v) => {
            let p: Policy =
                serde_json::from_value(v.clone()).map_err(|e| format!("node.capacity: {e}"))?;
            p.validate().map_err(|e| format!("node.capacity: {e}"))?;
            Ok(p)
        }
    }
}

/// Replaces the stored policy.
pub fn store(p: &Policy) -> io::Result<()> {
    p.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let v = serde_json::to_value(p).map_err(io::Error::other)?;
    crate::engine::persist_field("node", "capacity", v)
}

/// The limits in force now. A stored policy that does not parse limits
/// nothing; `GET /v1/node/capacity` names the error.
pub fn limits() -> Limits {
    load().map(|p| p.at(Clock::now()).0).unwrap_or_default()
}

/// What `physical` leaves to the schedulers now.
pub fn effective(physical: Capacity) -> Capacity {
    limits().apply(physical)
}

/// False while the policy has the GPU offline: the managed engine stays down.
pub fn gpu_allowed() -> bool {
    limits().gpu != Some(false)
}

/// The memory the policy allows now, in bytes; `None` when it sets no limit.
pub fn memory_ceiling() -> Option<usize> {
    limits()
        .memory_gib
        .map(|g| usize::try_from(u64::from(g) * GIB).unwrap_or(usize::MAX))
}

/// The `GET /v1/node/capacity` body.
pub fn status(physical: Capacity) -> Value {
    match load() {
        Ok(p) => {
            let (limits, window) = p.at(Clock::now());
            json!({
                "physical": physical,
                "policy": p,
                "effective": limits.apply(physical),
                "active_window": window.map(|i| &p.windows[i]),
            })
        }
        Err(e) => json!({
            "physical": physical,
            "policy": null,
            "effective": physical,
            "active_window": null,
            "error": e,
        }),
    }
}

/// Flips the policy's own GPU flag and stores it; returns whether the GPU is
/// now available. A window still overrides it while active.
pub fn toggle_gpu() -> Result<bool, String> {
    let mut p = load()?;
    let on = p.gpu == Some(false);
    p.gpu = Some(on);
    store(&p).map_err(|e| e.to_string())?;
    Ok(on)
}

/// The capacity now in words, one line per resource, then the active window.
pub fn describe(physical: Capacity) -> Vec<String> {
    let (limits, window) = match load() {
        Ok(p) => {
            let (l, w) = p.at(Clock::now());
            (l, w.map(|i| p.windows[i].clone()))
        }
        Err(e) => return vec![format!("Policy error: {e}")],
    };
    lines(physical, limits.apply(physical), window.as_ref())
}

fn lines(physical: Capacity, cap: Capacity, window: Option<&Window>) -> Vec<String> {
    let gib = |b: u64| b >> 30;
    let gpu = match (physical.gpus, cap.gpus) {
        (0, _) => "GPU: none".to_string(),
        (_, 0) => "GPU: offline".to_string(),
        (_, n) => format!("GPU: {n} available"),
    };
    let mut out = vec![
        gpu,
        format!("CPU: {} of {}", cap.cpus, physical.cpus),
        format!(
            "Memory: {} of {} GiB",
            gib(cap.memory_bytes),
            gib(physical.memory_bytes)
        ),
    ];
    if let Some(w) = window {
        out.push(format!("Window: {} {}-{}", w.days, w.from, w.to));
    }
    out
}

/// Puts a job behind the services on this host for CPU and disk. hanzod runs
/// raised for the quorum's sake and a child inherits that, so a job reading
/// weights would hold up the quorum's own writes. An idle disk is still all the
/// job's.
#[cfg(target_os = "linux")]
const JOB_CGROUP_CANDIDATES: &[&str] = &[
    "/sys/fs/cgroup/research.slice/jobs/cgroup.procs",
    "/sys/fs/cgroup/hanzo-build.slice/jobs/cgroup.procs",
];

#[cfg(target_os = "linux")]
fn open_job_cgroup(path: &std::path::Path) -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    // Only a delegated subgroup may receive a job. Never open an arbitrary
    // writable path from the environment, including a regular marker file.
    let relative = path.strip_prefix("/sys/fs/cgroup").ok()?;
    if relative.components().count() < 2
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        || relative.file_name()? != "cgroup.procs"
    {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // Safety: file remains open and fstatfs initializes stats on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    // libc exposes signed and unsigned filesystem magic types across Linux ABIs.
    (stats.f_type as u64 == libc::CGROUP2_SUPER_MAGIC as u64).then_some(file)
}

#[cfg(target_os = "linux")]
fn resolve_job_cgroup_procs() -> Option<std::fs::File> {
    let configured = std::env::var("HANZO_JOB_CGROUP_PROCS").ok();
    configured
        .as_deref()
        .map(str::trim)
        .into_iter()
        .chain(JOB_CGROUP_CANDIDATES.iter().copied())
        .find_map(|path| open_job_cgroup(path.as_ref()))
}

#[cfg(target_os = "linux")]
fn isolate_job_cgroup_at(cmd: &mut tokio::process::Command, procs: std::fs::File) {
    use std::os::fd::AsRawFd;
    // Safety: only write(2) runs in the child. The pre-opened descriptor
    // stays pinned to the selected group until exec and closes on exec.
    // If delegation is withdrawn, nice and idle I/O still apply.
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::write(procs.as_raw_fd(), b"0\n".as_ptr().cast(), 2);
            Ok(())
        });
    }
}

#[cfg(target_os = "linux")]
fn give_way(cmd: &mut tokio::process::Command) {
    const NICE: libc::c_int = 10;
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    const IOPRIO_IDLE: libc::c_int = 3 << 13;
    // Safety: these are bare system calls on the calling process.
    unsafe {
        cmd.pre_exec(|| {
            // A worker already below this stays there: raising needs privilege.
            let behind = libc::getpriority(libc::PRIO_PROCESS, 0) >= NICE;
            if (!behind && libc::setpriority(libc::PRIO_PROCESS, 0, NICE) != 0)
                || libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, IOPRIO_IDLE) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Confines a job's processes to the CPUs the policy allows now, the first
/// `cpus` of those hanzod may run on, behind the host's services. Linux only;
/// elsewhere jobs are admitted against the policy but not confined.
pub fn confine(cmd: &mut tokio::process::Command) {
    #[cfg(target_os = "linux")]
    {
        if let Some(procs_path) = resolve_job_cgroup_procs() {
            isolate_job_cgroup_at(cmd, procs_path);
        }
        give_way(cmd);
        let Some(n) = limits().cpus.map(|c| c as usize).filter(|&c| c > 0) else {
            return;
        };
        let size = std::mem::size_of::<libc::cpu_set_t>();
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::sched_getaffinity(0, size, &mut set) } != 0 {
            return;
        }
        let mut kept = 0usize;
        let mut cleared = false;
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if unsafe { libc::CPU_ISSET(cpu, &set) } {
                if kept < n {
                    kept += 1;
                } else {
                    unsafe { libc::CPU_CLR(cpu, &mut set) };
                    cleared = true;
                }
            }
        }
        if !cleared {
            return;
        }
        // Safety: `sched_setaffinity` is async-signal-safe and `set` is a copy.
        unsafe {
            cmd.pre_exec(move || {
                if libc::sched_setaffinity(0, size, &set) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_job_gives_way_to_the_host() {
        let own = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let mut cmd = crate::proc::bg_tokio_cmd("sh");
        cmd.args(["-c", "nice; ionice"]);
        confine(&mut cmd);
        let out = cmd.output().await.unwrap();
        let want = format!("{}\nidle\n", own.max(10));
        assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_job_keeps_a_stricter_inherited_nice_value() {
        let mut cmd = crate::proc::bg_tokio_cmd("nice");
        // Seed the child's inherited priority before confine runs. This
        // never changes the test process and needs no scheduling privilege.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpriority(libc::PRIO_PROCESS, 0, 19) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        confine(&mut cmd);
        let result = cmd.output().await.unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, b"19\n");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn isolate_job_cgroup_writes_self_marker_in_pre_exec() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("cgroup.procs");
        let moved = dir.path().join("old");
        let pinned = std::fs::File::create_new(&tmp).unwrap();
        assert!(open_job_cgroup(&tmp).is_none());
        assert!(open_job_cgroup("/sys/fs/cgroup/cgroup.procs".as_ref()).is_none());
        assert!(open_job_cgroup("/sys/fs/cgroup/jobs/../cgroup.procs".as_ref()).is_none());
        let mut cmd = crate::proc::bg_tokio_cmd("sh");
        cmd.args(["-c", "true"]);
        isolate_job_cgroup_at(&mut cmd, pinned);
        std::fs::rename(&tmp, &moved).unwrap();
        std::fs::write(&tmp, "replacement").unwrap();
        let status = cmd.status().await.unwrap();
        assert!(status.success());
        let recorded = std::fs::read_to_string(&moved).unwrap();
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "replacement");
        assert_eq!(recorded, "0\n");
    }

    const MON: u8 = 0;
    const FRI: u8 = 4;
    const SAT: u8 = 5;
    const SUN: u8 = 6;

    fn at(day: u8, hhmm: &str) -> Clock {
        Clock {
            day,
            minute: minute(hhmm).unwrap(),
        }
    }

    fn window(days: &str, from: &str, to: &str) -> Window {
        Window {
            days: days.into(),
            from: from.into(),
            to: to.into(),
            gpu: None,
            cpus: None,
            memory_gib: None,
        }
    }

    const BOX: Capacity = Capacity {
        gpus: 1,
        cpus: 16,
        memory_bytes: 128 * GIB,
    };

    #[test]
    fn day_sets() {
        assert_eq!(days("daily").unwrap(), 0x7f);
        assert_eq!(days("mon-fri").unwrap(), 0b001_1111);
        assert_eq!(days("sat,sun").unwrap(), 0b110_0000);
        assert_eq!(days("Sat, SUN").unwrap(), 0b110_0000);
        assert_eq!(days("fri-mon").unwrap(), 0b111_0001);
        assert_eq!(days("wed").unwrap(), 0b000_0100);
        assert!(days("").is_err());
        assert!(days("mon,,tue").is_err());
        assert!(days("weekday").is_err());
        assert!(days("mon-xyz").is_err());
    }

    #[test]
    fn times() {
        assert_eq!(minute("00:00").unwrap(), 0);
        assert_eq!(minute("07:30").unwrap(), 450);
        assert_eq!(minute("23:59").unwrap(), 1439);
        for bad in ["24:00", "12:60", "7", "ab:cd", ""] {
            assert!(minute(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn same_day_window() {
        let s = window("mon-fri", "09:00", "17:00").span().unwrap();
        assert!(s.contains(at(MON, "09:00")));
        assert!(s.contains(at(FRI, "16:59")));
        assert!(!s.contains(at(FRI, "17:00")));
        assert!(!s.contains(at(MON, "08:59")));
        assert!(!s.contains(at(SAT, "12:00")));
    }

    #[test]
    fn window_crossing_midnight_belongs_to_its_start_day() {
        let s = window("mon-fri", "22:00", "07:00").span().unwrap();
        assert!(s.contains(at(MON, "22:00")));
        assert!(s.contains(at(FRI, "23:30")));
        // Friday night runs into Saturday morning.
        assert!(s.contains(at(SAT, "06:59")));
        assert!(!s.contains(at(SAT, "07:00")));
        // Sunday night is not a weekday night.
        assert!(!s.contains(at(SUN, "23:00")));
        assert!(!s.contains(at(MON, "03:00")));
        assert!(s.contains(at(MON + 1, "03:00")));
        assert!(!s.contains(at(MON, "12:00")));
    }

    #[test]
    fn equal_ends_mean_the_whole_day() {
        let s = window("sat,sun", "00:00", "00:00").span().unwrap();
        assert!(s.contains(at(SAT, "00:00")));
        assert!(s.contains(at(SUN, "23:59")));
        assert!(!s.contains(at(MON, "00:00")));
        assert!(!s.contains(at(FRI, "23:59")));
    }

    #[test]
    fn base_limits_without_an_active_window() {
        let p = Policy {
            gpu: Some(false),
            cpus: Some(8),
            memory_gib: Some(48),
            windows: vec![],
        };
        let (l, w) = p.at(at(MON, "12:00"));
        assert_eq!(w, None);
        assert_eq!(
            l.apply(BOX),
            Capacity {
                gpus: 0,
                cpus: 8,
                memory_bytes: 48 * GIB
            }
        );
    }

    #[test]
    fn first_active_window_overrides_the_base_field_by_field() {
        let p = Policy {
            gpu: Some(false),
            cpus: Some(8),
            memory_gib: None,
            windows: vec![
                Window {
                    gpu: Some(true),
                    memory_gib: Some(96),
                    ..window("daily", "22:00", "07:00")
                },
                Window {
                    cpus: Some(2),
                    ..window("daily", "00:00", "00:00")
                },
            ],
        };
        // Overnight: the first window turns the GPU on and sets memory; cpus stays the base 8.
        let (l, w) = p.at(at(SAT, "02:00"));
        assert_eq!(w, Some(0));
        assert_eq!(
            l.apply(BOX),
            Capacity {
                gpus: 1,
                cpus: 8,
                memory_bytes: 96 * GIB
            }
        );
        // Daytime: only the all-day window is active.
        let (l, w) = p.at(at(SAT, "12:00"));
        assert_eq!(w, Some(1));
        assert_eq!(
            l.apply(BOX),
            Capacity {
                gpus: 0,
                cpus: 2,
                memory_bytes: 128 * GIB
            }
        );
    }

    #[test]
    fn effective_never_exceeds_the_machine() {
        let l = Limits {
            gpu: Some(true),
            cpus: Some(64),
            memory_gib: Some(512),
        };
        assert_eq!(l.apply(BOX), BOX);
        let cpu_only = Capacity { gpus: 0, ..BOX };
        assert_eq!(l.apply(cpu_only).gpus, 0);
        assert_eq!(Limits::default().apply(BOX), BOX);
        // Unreported memory takes the limit as stated.
        let unknown = Capacity {
            memory_bytes: 0,
            ..BOX
        };
        assert_eq!(l.apply(unknown).memory_bytes, 512 * GIB);
    }

    #[test]
    fn policy_json_is_strict() {
        let p: Policy = serde_json::from_str(
            r#"{"gpu":false,"windows":[{"days":"mon-fri","from":"22:00","to":"07:00","gpu":true}]}"#,
        )
        .unwrap();
        assert!(p.validate().is_ok());
        assert_eq!(p.windows[0].gpu, Some(true));
        assert!(serde_json::from_str::<Policy>(r#"{"memory_gb":8}"#).is_err());
        assert!(serde_json::from_str::<Policy>(
            r#"{"windows":[{"days":"daily","from":"1:00","to":"2:00","gpus":1}]}"#
        )
        .is_err());
        let bad: Policy = serde_json::from_str(
            r#"{"windows":[{"days":"weekdays","from":"22:00","to":"07:00"}]}"#,
        )
        .unwrap();
        assert!(bad.validate().unwrap_err().starts_with("windows[0]"));
        // Absent fields stay absent on the way out.
        assert_eq!(serde_json::to_value(Policy::default()).unwrap(), json!({}));
    }

    #[test]
    fn described_for_the_tray() {
        let offline = Capacity {
            gpus: 0,
            cpus: 8,
            memory_bytes: 48 * GIB,
        };
        assert_eq!(
            lines(BOX, offline, None),
            vec!["GPU: offline", "CPU: 8 of 16", "Memory: 48 of 128 GiB"]
        );
        let night = window("mon-fri", "22:00", "07:00");
        assert_eq!(
            lines(BOX, BOX, Some(&night)),
            vec![
                "GPU: 1 available",
                "CPU: 16 of 16",
                "Memory: 128 of 128 GiB",
                "Window: mon-fri 22:00-07:00"
            ]
        );
        let cpu_box = Capacity { gpus: 0, ..BOX };
        assert_eq!(lines(cpu_box, cpu_box, None)[0], "GPU: none");
    }

    #[test]
    fn local_clock_is_in_range() {
        let c = Clock::now();
        assert!(c.day < 7);
        assert!(c.minute < 1440);
    }
}
