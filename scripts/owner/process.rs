// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Linux observations for the disposable subprocesses only. Never walk
//! other processes, inspect command lines or attach an existing process.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{self, Child, Command};

pub type Digest = [u8; 64];

pub fn digest(path: impl AsRef<Path>) -> Digest {
    let sum = Command::new("/usr/bin/sha256sum")
        .env_clear()
        .arg("--")
        .arg(path.as_ref())
        .output()
        .unwrap();
    assert!(sum.status.success());
    let digest: Digest = sum.stdout[..64].try_into().unwrap();
    assert!(digest.iter().all(u8::is_ascii_hexdigit));
    digest
}

fn group(pid: u32) -> PathBuf {
    let data = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    assert_eq!(data.lines().count(), 1);
    let rel = Path::new(data.trim_end().strip_prefix("0::/").unwrap());
    assert!(rel.components().all(|c| matches!(c, Component::Normal(_))));
    Path::new("/sys/fs/cgroup").join(rel)
}

pub struct Group {
    pub path: PathBuf,
}

impl Group {
    pub fn create(observer: bool) -> Self {
        let uid = fs::metadata("/proc/self").unwrap().uid();
        let pid = process::id();
        let scope = group(pid);
        assert_ne!(uid, 0);
        assert_eq!(scope.metadata().unwrap().uid(), uid);
        assert!(scope.starts_with(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice")));
        assert!(scope.extension().is_some_and(|e| e == "scope"));
        let role = if observer { "observer" } else { "supervisor" };
        let path = scope.join(format!("owner-test-{pid}-{role}"));
        // Never adopt or clean up a pre-existing directory.
        fs::create_dir(&path).unwrap();
        Self { path }
    }

    pub fn attach(&self, child: &Child) {
        assert_eq!(self.path.parent().unwrap(), group(process::id()));
        assert_eq!(group(child.id()), group(process::id()));
        assert_eq!(identity(child.id()).parent, process::id());
        let mut list = OpenOptions::new()
            .write(true)
            .open(self.path.join("cgroup.procs"))
            .unwrap();
        // A cgroup control write is one operation. Never send a trailing
        // newline in a second system call.
        let request = format!("{}\n", child.id());
        assert_eq!(list.write(request.as_bytes()).unwrap(), request.len());
        assert_eq!(group(child.id()), self.path);
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        fs::remove_dir(&self.path).unwrap();
        assert!(!self.path.try_exists().unwrap());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub start: u64,
}

impl Process {
    // A fixture identifier. It makes no claim about a manager invocation.
    pub fn id(self) -> [u8; 16] {
        ((u128::from(self.pid) << 64) | u128::from(self.start)).to_be_bytes()
    }
}

fn identity(pid: u32) -> Process {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let mut fields = stat.rsplit_once(") ").unwrap().1.split_ascii_whitespace();
    assert!(!matches!(fields.next(), None | Some("Z" | "X")));
    let parent = fields.next().unwrap().parse().unwrap();
    let start = fields.nth(17).unwrap().parse().unwrap();
    Process { pid, parent, start }
}

pub fn verify(pid: u32, parent: u32, expected: &Group, sha: Digest) -> Option<Process> {
    let who = identity(pid);
    (who.parent == parent
        && group(pid) == expected.path
        && digest(format!("/proc/{pid}/exe")) == sha
        && who == identity(pid))
    .then_some(who)
}

fn owns(pid: u32, pipe: &Path) -> bool {
    fs::read_dir(format!("/proc/{pid}/fd")).unwrap().any(|fd| {
        // Fixture peers have no transient descriptors while paused.
        fs::read_link(fd.unwrap().path()).unwrap() == pipe
    })
}

pub fn pipes(worker: u32, supervisor: u32, observer: u32) -> Option<[PathBuf; 2]> {
    let links = [0, 1].map(|fd| fs::read_link(format!("/proc/{worker}/fd/{fd}")).unwrap());
    (links[0] != links[1]
        && links.iter().all(|link| {
            link.to_str().unwrap().starts_with("pipe:[")
                && owns(supervisor, link)
                && !owns(observer, link)
        }))
    .then_some(links)
}
