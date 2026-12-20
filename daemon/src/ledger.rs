//! The action ledger: an append-only record of every privileged action
//! (a worker or child started, an identity switched, a chain turned on).
//! One JSON line per action with a monotonic id, written 0600 and never
//! rewritten. No token, key or bearer is ever written to it.
//!
//! The file is a hash chain: every line carries `prev`, the SHA-256 of the line before it
//! (64 zeros before the first). An edited, dropped or inserted line breaks the chain from
//! there on; [`verify`] finds where. A line is acknowledged only after it is fsynced.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The `prev` of the first line.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct Ledger {
    path: PathBuf,
    /// The next id and the SHA-256 of the last line: the `prev` of the next line.
    head: Mutex<(u64, String)>,
}

fn link(line: &str) -> String {
    hex::encode(Sha256::digest(line.as_bytes()))
}

impl Ledger {
    pub fn open(path: PathBuf) -> Ledger {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let prev = text.lines().last().map(link).unwrap_or_else(|| GENESIS.into());
        Ledger { path, head: Mutex::new((text.lines().count() as u64 + 1, prev)) }
    }

    /// Record `action` by `who` on `what`. Returns the ledger id, 0 when the line was not
    /// durably written.
    pub fn record(&self, who: &str, action: &str, what: &str) -> u64 {
        self.record_with(who, action, what, json!({}))
    }

    /// Record `action` by `who` on `what` with the fields of `detail` beside it
    /// (who owns the usage, who pays, how much). A field of `detail` never
    /// replaces `id`, `at`, `who`, `action`, `what` or `prev`. Returns the ledger id,
    /// 0 when the line was not durably written.
    pub fn record_with(&self, who: &str, action: &str, what: &str, detail: serde_json::Value) -> u64 {
        self.try_record_with(who, action, what, detail).unwrap_or(0)
    }

    /// [`Self::record_with`] that says why a line was not written. The id is returned only
    /// once the line, newline included, is on disk; a failed write leaves the file as it was
    /// and the chain where it was.
    pub fn try_record_with(
        &self,
        who: &str,
        action: &str,
        what: &str,
        detail: serde_json::Value,
    ) -> std::io::Result<u64> {
        let mut head = self.head.lock().unwrap();
        let (id, prev) = (head.0, head.1.clone());
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut entry = serde_json::Map::new();
        if let serde_json::Value::Object(fields) = detail {
            entry.extend(fields);
        }
        entry.extend([
            ("id".to_string(), json!(id)),
            ("at".to_string(), json!(at)),
            ("who".to_string(), json!(who)),
            ("action".to_string(), json!(action)),
            ("what".to_string(), json!(what)),
            ("prev".to_string(), json!(prev)),
        ]);
        let line = serde_json::Value::Object(entry).to_string();
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        if let Some(dir) = dir {
            std::fs::create_dir_all(dir)?;
        }
        let created = !self.path.exists();
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&self.path)?;
        // A new file is in its directory only once the directory is synced; done before the
        // line, so a failure here leaves nothing to take back.
        #[cfg(unix)]
        {
            if let (true, Some(dir)) = (created, dir) {
                std::fs::File::open(dir)?.sync_all()?;
            }
        }
        #[cfg(not(unix))]
        let _ = (created, dir);
        let len = f.metadata()?.len();
        if let Err(e) = writeln!(f, "{line}").and_then(|_| f.sync_all()) {
            let _ = f.set_len(len);
            return Err(e);
        }
        *head = (id + 1, link(&line));
        Ok(id)
    }
}

impl Ledger {
    /// The newest line whose field `key` is the string `value`, searched in the last
    /// [`FIND_WINDOW`] bytes of the file only: a caller that just wrote the line it asks for
    /// finds it there, and a file of any size is never read whole. The line is returned as it
    /// is on disk, parsed.
    pub fn find_recent(&self, key: &str, value: &str) -> Option<serde_json::Value> {
        use std::io::{Read, Seek, SeekFrom};
        let _head = self.head.lock().unwrap();
        let mut f = std::fs::File::open(&self.path).ok()?;
        let len = f.metadata().ok()?.len();
        let start = len.saturating_sub(FIND_WINDOW);
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut bytes = Vec::new();
        f.take(FIND_WINDOW).read_to_end(&mut bytes).ok()?;
        let text = String::from_utf8_lossy(&bytes);
        let mut lines = text.lines();
        if start > 0 {
            lines.next(); // the cut at the start of the window is not a whole line
        }
        lines
            .rev()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| v.get(key).and_then(|x| x.as_str()) == Some(value))
    }
}

/// How much of the end of the file [`Ledger::find_recent`] reads.
const FIND_WINDOW: u64 = 1 << 20;

/// Walk the chain of the ledger at `path`: the number of lines it holds, or the 1-based
/// number of the first line that does not link to the one before. Lines written before the
/// ledger was chained (no `prev`, none after them chained) are the unverified start of the
/// file; the first chained line pins the last of them.
pub fn verify(path: &Path) -> Result<u64, u64> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(1),
    };
    let mut want = GENESIS.to_string();
    let mut chained = false;
    let mut n = 0u64;
    for line in text.lines() {
        n += 1;
        let v = serde_json::from_str::<serde_json::Value>(line).ok();
        let prev = v.as_ref().and_then(|v| v.get("prev")).and_then(|p| p.as_str());
        let legacy = !chained && v.as_ref().is_some_and(|v| v.get("prev").is_none());
        if prev == Some(want.as_str()) {
            chained = true;
        } else if !legacy {
            return Err(n);
        }
        want = link(line);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_monotonic_across_reopen() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        let l = Ledger::open(p.clone());
        assert_eq!(l.record("hanzo/z", "spawn", "cloud"), 1);
        assert_eq!(l.record("hanzo/z", "spawn", "dev"), 2);
        assert_eq!(Ledger::open(p).record("hanzo/z", "stop", "dev"), 3);
    }

    #[test]
    fn detail_rides_beside_the_entry_and_never_replaces_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        let l = Ledger::open(p.clone());
        l.record_with("hanzo/z", "vm.exec", "u-1", json!({ "owner": "sub-1", "payer": "hanzo", "who": "forged", "id": 99, "prev": "forged" }));
        let line: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&p).unwrap().lines().next().unwrap()).unwrap();
        assert_eq!(line["owner"], "sub-1");
        assert_eq!(line["payer"], "hanzo");
        assert_eq!(line["who"], "hanzo/z");
        assert_eq!(line["id"], 1);
        assert_eq!(line["prev"], GENESIS);
    }

    #[test]
    fn find_recent_returns_the_newest_match_and_reads_only_the_tail() {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::open(d.path().join("ledger"));
        l.record_with("hanzo/z", "engine.attest", "a", json!({ "record": "r1", "n": 1 }));
        l.record_with("hanzo/z", "engine.attest", "a", json!({ "record": "r1", "n": 2 }));
        assert_eq!(l.find_recent("record", "r1").unwrap()["n"], 2);
        assert!(l.find_recent("record", "r2").is_none());
        assert!(l.find_recent("record", "").is_none());

        // Push the first line out of the window: a line older than the tail is not found, and
        // the half line at the cut is not mistaken for one.
        l.record_with("hanzo/z", "engine.attest", "a", json!({ "record": "old" }));
        let filler = "x".repeat(4096);
        for _ in 0..(FIND_WINDOW as usize / 4096 + 8) {
            l.record_with("hanzo/z", "noise", "a", json!({ "pad": filler }));
        }
        l.record_with("hanzo/z", "engine.attest", "a", json!({ "record": "new" }));
        assert!(l.find_recent("record", "old").is_none());
        assert_eq!(l.find_recent("record", "new").unwrap()["action"], "engine.attest");
    }

    fn written(n: usize) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        let l = Ledger::open(p.clone());
        for i in 0..n {
            l.record("hanzo/z", "spawn", &format!("c{i}"));
        }
        (d, p)
    }

    fn rewrite(p: &Path, f: impl FnOnce(&mut Vec<String>)) {
        let mut lines: Vec<String> = std::fs::read_to_string(p).unwrap().lines().map(str::to_owned).collect();
        f(&mut lines);
        std::fs::write(p, lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn each_line_names_the_hash_of_the_one_before_and_reopening_continues_the_chain() {
        let (_d, p) = written(3);
        assert_eq!(verify(&p), Ok(3));
        let lines: Vec<String> = std::fs::read_to_string(&p).unwrap().lines().map(str::to_owned).collect();
        let prev = |l: &str| serde_json::from_str::<serde_json::Value>(l).unwrap()["prev"].as_str().unwrap().to_string();
        assert_eq!(prev(&lines[0]), GENESIS);
        assert_eq!(prev(&lines[1]), link(&lines[0]));
        assert_eq!(prev(&lines[2]), link(&lines[1]));

        Ledger::open(p.clone()).record("hanzo/z", "stop", "c0");
        assert_eq!(verify(&p), Ok(4));
    }

    #[test]
    fn an_edited_dropped_inserted_or_reordered_line_breaks_the_chain() {
        let (_d, p) = written(4);
        rewrite(&p, |l| l[1] = l[1].replace("\"what\":\"c1\"", "\"what\":\"cX\""));
        assert_eq!(verify(&p), Err(3), "the line after the edit no longer links");

        let (_d, p) = written(4);
        rewrite(&p, |l| {
            l.remove(1);
        });
        assert_eq!(verify(&p), Err(2));

        let (_d, p) = written(4);
        rewrite(&p, |l| {
            let copy = l[0].clone();
            l.insert(2, copy);
        });
        assert_eq!(verify(&p), Err(3));

        let (_d, p) = written(4);
        rewrite(&p, |l| l.swap(1, 2));
        assert_eq!(verify(&p), Err(2));

        let (_d, p) = written(4);
        rewrite(&p, |l| l[3] = "not json".into());
        assert_eq!(verify(&p), Err(4));
    }

    #[test]
    fn a_chained_line_stripped_of_its_link_breaks_the_chain() {
        let (_d, p) = written(3);
        rewrite(&p, |l| {
            let mut v: serde_json::Value = serde_json::from_str(&l[2]).unwrap();
            v.as_object_mut().unwrap().remove("prev");
            l[2] = v.to_string();
        });
        assert_eq!(verify(&p), Err(3));
    }

    #[test]
    fn a_ledger_written_before_chaining_is_continued_and_pinned_by_its_last_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        std::fs::write(&p, "{\"id\":1,\"who\":\"a\"}\n{\"id\":2,\"who\":\"a\"}\n").unwrap();
        assert_eq!(verify(&p), Ok(2));
        assert_eq!(Ledger::open(p.clone()).record("hanzo/z", "spawn", "c"), 3);
        assert_eq!(verify(&p), Ok(3));

        rewrite(&p, |l| l[1] = "{\"id\":2,\"who\":\"b\"}".into());
        assert_eq!(verify(&p), Err(3), "the first chained line pins the legacy tail");
    }

    #[test]
    fn a_write_that_fails_returns_no_id_and_leaves_the_chain_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        let l = Ledger::open(p.clone());
        assert_eq!(l.record("hanzo/z", "spawn", "c0"), 1);
        let good = std::fs::read(&p).unwrap();

        // A directory where the file must be: the open fails.
        let blocked = Ledger::open(d.path().to_path_buf());
        assert!(blocked.try_record_with("hanzo/z", "spawn", "c1", json!({})).is_err());
        assert_eq!(blocked.record("hanzo/z", "spawn", "c1"), 0);

        assert_eq!(std::fs::read(&p).unwrap(), good);
        assert_eq!(l.record("hanzo/z", "spawn", "c2"), 2, "the id was not spent");
        assert_eq!(verify(&p), Ok(2));
    }

    /// A device that takes the open and refuses every byte: a full disk.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_disk_acknowledges_nothing() {
        let l = Ledger { path: PathBuf::from("/dev/full"), head: Mutex::new((1, GENESIS.into())) };
        assert!(l.try_record_with("hanzo/z", "spawn", "c", json!({})).is_err());
        assert_eq!(l.record("hanzo/z", "spawn", "c"), 0);
        assert_eq!(*l.head.lock().unwrap(), (1, GENESIS.to_string()));
    }
}
