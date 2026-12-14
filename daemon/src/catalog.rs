//! `/v1/ai/catalog`: the Zen models this machine can run, which are on disk,
//! and which one the engine serves. Answered by hanzod itself, so it works
//! before the engine has ever started.
//!
//!   GET  /v1/ai/catalog          models, installed or not, with the memory-sized pick
//!   POST /v1/ai/catalog/pull     {"id"}: download one into the shared Hugging Face cache
//!   POST /v1/ai/catalog/select   {"id"}: serve it (the engine restarts onto it)
//!
//! Weights live in one cache, `<hub>/models--<org>--<repo>/`, the layout the
//! engine reads, so a model pulled here is never copied and one already pulled
//! by `hf` is already installed. A download is checked against the SHA-256 the
//! host publishes for the file before it is linked in.

use crate::engine::Engine;
use crate::ledger::Ledger;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GIB: u64 = 1 << 30;

/// Where weights are fetched from. One host; the engine never reaches it.
const HOST: &str = "https://huggingface.co";

#[derive(Debug)]
pub struct Entry {
    pub id: &'static str,
    pub name: &'static str,
    pub repo: &'static str,
    pub file: &'static str,
    pub bytes: u64,
    /// Optional companion PLE shard GGUF in the same repo, loaded alongside `file`.
    pub ple_file: Option<&'static str>,
    pub ple_bytes: u64,
    /// The least RAM, in GiB, the machine should have to run it comfortably.
    pub memory: u64,
}

impl Entry {
    pub const fn total_bytes(&self) -> u64 {
        self.bytes + self.ple_bytes
    }

    pub fn gguf_files_arg(&self) -> String {
        match self.ple_file {
            Some(ple) => format!("{};{ple}", self.file),
            None => self.file.to_string(),
        }
    }
}

/// Smallest first. Each is a GGUF the shipped engine loads on Metal.
pub const MODELS: [Entry; 4] = [
    Entry {
        id: "zen-eco-3b-agent",
        name: "Zen Eco 3B Agent",
        repo: "zenlm/zen-eco-4b-agent-gguf",
        file: "zen-eco-3b-agent-q4_k_m.gguf",
        bytes: 1_929_902_464,
        ple_file: None,
        ple_bytes: 0,
        memory: 8,
    },
    Entry {
        id: "zen-eco-3b-agent-q8",
        name: "Zen Eco 3B Agent (8-bit)",
        repo: "zenlm/zen-eco-4b-agent-gguf",
        file: "zen-eco-3b-agent-q8_0.gguf",
        bytes: 3_285_475_712,
        ple_file: None,
        ple_bytes: 0,
        memory: 16,
    },
    Entry {
        id: "zen7-mini",
        name: "Zen 7 Mini",
        repo: "zenlm/zen7-mini-35b-a3b-GGUF",
        file: "Zen7-Mini-35B-A3B-PQ2_0.gguf",
        bytes: 12_270_352_032,
        ple_file: Some("Zen7-Mini-35B-A3B-PLE-Q4_0.gguf"),
        ple_bytes: 11_520_260_992,
        memory: 24,
    },
    Entry {
        id: "zen7",
        name: "Zen 7",
        repo: "zenlm/zen7-35b-a3b-GGUF",
        file: "Zen7-35B-A3B-Q4_K_M.gguf",
        bytes: 21_984_360_064,
        ple_file: Some("Zen7-35B-A3B-PLE-Q8_0.gguf"),
        ple_bytes: 21_760_490_368,
        memory: 48,
    },
];

pub fn find(id: &str) -> Option<&'static Entry> {
    MODELS.iter().find(|m| m.id == id)
}

/// Physical memory in bytes.
pub fn memory() -> u64 {
    #[cfg(target_os = "macos")]
    {
        let mut v: u64 = 0;
        let mut n = std::mem::size_of::<u64>();
        let name = std::ffi::CString::new("hw.memsize").unwrap();
        let rc = unsafe { libc::sysctlbyname(name.as_ptr(), &mut v as *mut u64 as *mut _, &mut n, std::ptr::null_mut(), 0) };
        if rc == 0 {
            return v;
        }
        0
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("MemTotal:")?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()))
            .map(|kb| kb * 1024)
            .unwrap_or(0)
    }
}

/// The largest model the memory runs comfortably, else the smallest.
pub fn recommended(memory_bytes: u64) -> &'static Entry {
    MODELS.iter().rev().find(|m| memory_bytes >= m.memory * GIB).unwrap_or(&MODELS[0])
}

/// The Hugging Face hub cache, as `hf` and the engine resolve it.
pub fn hub() -> PathBuf {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    env("HF_HUB_CACHE")
        .or_else(|| env("HF_HOME").map(|h| h.join("hub")))
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".cache").join("huggingface").join("hub"))
}

fn repo_dir(hub: &Path, repo: &str) -> PathBuf {
    hub.join(format!("models--{}", repo.replace('/', "--")))
}

/// The file's path in the cache, when it is there and whole (including any companion PLE shard).
pub fn installed(hub: &Path, e: &Entry) -> Option<PathBuf> {
    let dir = repo_dir(hub, e.repo);
    let commit = std::fs::read_to_string(dir.join("refs").join("main")).ok()?;
    let snap = dir.join("snapshots").join(commit.trim());
    let main_path = snap.join(e.file);
    if std::fs::metadata(&main_path).ok()?.len() != e.bytes {
        return None;
    }
    if let Some(ple) = e.ple_file {
        let ple_path = snap.join(ple);
        if std::fs::metadata(&ple_path).ok()?.len() != e.ple_bytes {
            return None;
        }
    }
    Some(main_path)
}

#[derive(Clone, Default)]
struct Pull {
    state: &'static str,
    done: u64,
    total: u64,
    error: Option<String>,
}

pub struct Catalog {
    pub engine: Arc<Engine>,
    pub ledger: Arc<Ledger>,
    pulls: Arc<Mutex<HashMap<&'static str, Pull>>>,
}

impl Catalog {
    pub fn new(engine: Arc<Engine>, ledger: Arc<Ledger>) -> Catalog {
        Catalog { engine, ledger, pulls: Arc::new(Mutex::new(HashMap::new())) }
    }

    fn list(&self) -> Response {
        let hub = hub();
        let mem = memory();
        let selected = self.engine.model();
        let pulls = self.pulls.lock().unwrap();
        let models: Vec<Value> = MODELS
            .iter()
            .map(|m| {
                let p = pulls.get(m.id).cloned().unwrap_or_default();
                json!({
                    "id": m.id, "name": m.name, "bytes": m.total_bytes(), "memory_gb": m.memory,
                    "installed": installed(&hub, m).is_some(),
                    "selected": selected.map(|s| s.id) == Some(m.id),
                    "pull": { "state": if p.state.is_empty() { "idle" } else { p.state }, "done": p.done, "total": p.total, "error": p.error },
                })
            })
            .collect();
        Response::json(200, &json!({ "memory_bytes": mem, "recommended": recommended(mem).id, "selected": selected.map(|s| s.id), "models": models }))
    }

    fn pull(&self, who: &str, id: &str) -> Response {
        let Some(e) = find(id) else { return Response::error(404, "no such model") };
        {
            let mut pulls = self.pulls.lock().unwrap();
            if pulls.get(e.id).is_some_and(|p| p.state == "pulling") {
                return Response::json(200, &json!({ "id": e.id, "state": "pulling" }));
            }
            pulls.insert(e.id, Pull { state: "pulling", total: e.total_bytes(), ..Pull::default() });
        }
        self.ledger.record(who, "pull", &format!("{} from {}", e.id, e.repo));
        let pulls = self.pulls.clone();
        std::thread::spawn(move || {
            let result = download(&hub(), e, &|done| {
                if let Some(p) = pulls.lock().unwrap().get_mut(e.id) {
                    p.done = done;
                }
            });
            let mut pulls = pulls.lock().unwrap();
            let p = pulls.entry(e.id).or_default();
            match result {
                Ok(()) => {
                    p.state = "done";
                    p.done = p.total;
                    p.error = None;
                }
                Err(err) => {
                    p.state = "failed";
                    p.error = Some(err.to_string());
                }
            }
        });
        Response::json(200, &json!({ "id": e.id, "state": "pulling" }))
    }
}

/// Fetch `e` (and its companion PLE shard, when present) into the cache.
/// The first request per file is not followed: its headers name the commit
/// and the file's SHA-256, and the redirect target is the bytes.
fn download(hub: &Path, e: &Entry, progress: &dyn Fn(u64)) -> io::Result<()> {
    download_from(HOST, hub, e, progress)
}

fn download_from(host: &str, hub: &Path, e: &Entry, progress: &dyn Fn(u64)) -> io::Result<()> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();
    let dir = repo_dir(hub, e.repo);
    let (mut commit, main_etag) =
        download_file(&agent, host, &dir, e.repo, e.file, e.bytes, progress)?;
    let ple_blob = match e.ple_file {
        Some(ple) => {
            let (ple_commit, ple_etag) = download_file(
                &agent,
                host,
                &dir,
                e.repo,
                ple,
                e.ple_bytes,
                &|done| progress(e.bytes + done),
            )?;
            commit = ple_commit;
            Some((ple, ple_etag))
        }
        None => None,
    };

    let snap = dir.join("snapshots").join(&commit);
    std::fs::create_dir_all(&snap)?;
    link_snapshot_blob(&snap, e.file, &main_etag)?;
    if let Some((ple, ple_etag)) = ple_blob {
        link_snapshot_blob(&snap, ple, &ple_etag)?;
    }
    std::fs::create_dir_all(dir.join("refs"))?;
    std::fs::write(dir.join("refs").join("main"), &commit)
}

fn download_file(
    agent: &ureq::Agent,
    host: &str,
    dir: &Path,
    repo: &str,
    file: &str,
    expected_bytes: u64,
    progress: &dyn Fn(u64),
) -> io::Result<(String, String)> {
    let other = |m: String| io::Error::other(m);
    let url = format!("{host}/{repo}/resolve/main/{file}");
    let head = agent.get(&url).call().map_err(|x| other(format!("{url}: {x}")))?;
    let commit = head.header("x-repo-commit").ok_or_else(|| other("the host named no commit".into()))?.to_string();
    let etag = head.header("x-linked-etag").unwrap_or("").trim_matches('"').to_string();
    if etag.len() != 64 || !etag.bytes().all(|b| b.is_ascii_hexdigit()) || commit.is_empty() || commit.contains(['/', '.']) {
        return Err(other("the host named no SHA-256 for the file".into()));
    }
    let blob = dir.join("blobs").join(&etag);
    let already_whole = blob.is_file() && std::fs::metadata(&blob).is_ok_and(|m| m.len() == expected_bytes);
    if already_whole {
        progress(expected_bytes);
    } else {
        let part = dir.join("blobs").join(format!("{etag}.incomplete"));
        std::fs::create_dir_all(dir.join("blobs"))?;
        let have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0).min(expected_bytes);
        if have < expected_bytes {
            let target = head.header("location").ok_or_else(|| other("the host named no location".into()))?;
            let mut req = agent.get(target);
            if have > 0 {
                req = req.set("Range", &format!("bytes={have}-"));
            }
            let resp = req.call().map_err(|x| other(format!("download: {x}")))?;
            let resume = resp.status() == 206;
            let mut out = std::fs::OpenOptions::new().create(true).write(true).append(resume).truncate(!resume).open(&part)?;
            let mut done = if resume { have } else { 0 };
            let mut body = resp.into_reader();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = body.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                done += n as u64;
                progress(done);
            }
            out.flush()?;
            drop(out);
        } else {
            progress(expected_bytes);
        }
        if std::fs::metadata(&part)?.len() != expected_bytes {
            return Err(other("the download ended short; pull again to resume".into()));
        }
        if sha256_hex(&part)? != etag {
            let _ = std::fs::remove_file(&part);
            return Err(other("the download did not match the host's SHA-256".into()));
        }
        std::fs::rename(&part, &blob)?;
    }
    Ok((commit, etag))
}

fn link_snapshot_blob(snap: &Path, file: &str, etag: &str) -> io::Result<()> {
    let link = snap.join(file);
    let _ = std::fs::remove_file(&link);
    #[cfg(unix)]
    std::os::unix::fs::symlink(Path::new("../../blobs").join(etag), &link)?;
    Ok(())
}

fn sha256_hex(p: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn id_of(req: &Request) -> Option<String> {
    serde_json::from_slice::<Value>(&req.body).ok()?.get("id")?.as_str().map(str::to_owned)
}

impl Subsystem for Catalog {
    fn name(&self) -> &'static str {
        "ai-catalog"
    }
    fn prefix(&self) -> &'static str {
        "/v1/ai/catalog"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let r = match (req.method.as_str(), req.path()) {
                ("GET", "/v1/ai/catalog") => self.list(),
                ("POST", "/v1/ai/catalog/pull") => match id_of(&req) {
                    Some(id) => self.pull(who, &id),
                    None => Response::error(400, "body must be {\"id\": \"<model>\"}"),
                },
                ("POST", "/v1/ai/catalog/select") => match id_of(&req).as_deref().and_then(find) {
                    Some(e) if installed(&hub(), e).is_some() => {
                        self.ledger.record(who, "select", e.id);
                        match self.engine.select(e.id).await {
                            Ok(()) => Response::json(200, &json!({ "selected": e.id })),
                            Err(x) => Response::error(502, &x.to_string()),
                        }
                    }
                    Some(_) => Response::error(409, "that model is not installed; pull it first"),
                    None => Response::error(404, "no such model"),
                },
                _ => Response::error(405, "GET the catalog, POST pull or select"),
            };
            Ok(Reply::Whole(r))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_returns_zen7_entries_with_ple_shards() {
        let eco = find("zen-eco-3b-agent").expect("zen-eco-3b-agent");
        assert!(eco.ple_file.is_none());
        assert_eq!(eco.ple_bytes, 0);
        assert_eq!(eco.total_bytes(), eco.bytes);
        assert_eq!(eco.gguf_files_arg(), "zen-eco-3b-agent-q4_k_m.gguf");

        let mini = find("zen7-mini").expect("zen7-mini");
        assert_eq!(mini.name, "Zen 7 Mini");
        assert_eq!(mini.repo, "zenlm/zen7-mini-35b-a3b-GGUF");
        assert_eq!(mini.file, "Zen7-Mini-35B-A3B-PQ2_0.gguf");
        assert_eq!(mini.bytes, 12_270_352_032);
        assert_eq!(mini.ple_file, Some("Zen7-Mini-35B-A3B-PLE-Q4_0.gguf"));
        assert_eq!(mini.ple_bytes, 11_520_260_992);
        assert_eq!(mini.total_bytes(), 12_270_352_032 + 11_520_260_992);
        assert_eq!(mini.memory, 24);
        assert_eq!(
            mini.gguf_files_arg(),
            "Zen7-Mini-35B-A3B-PQ2_0.gguf;Zen7-Mini-35B-A3B-PLE-Q4_0.gguf"
        );

        let full = find("zen7").expect("zen7");
        assert_eq!(full.name, "Zen 7");
        assert_eq!(full.repo, "zenlm/zen7-35b-a3b-GGUF");
        assert_eq!(full.file, "Zen7-35B-A3B-Q4_K_M.gguf");
        assert_eq!(full.bytes, 21_984_360_064);
        assert_eq!(full.ple_file, Some("Zen7-35B-A3B-PLE-Q8_0.gguf"));
        assert_eq!(full.ple_bytes, 21_760_490_368);
        assert_eq!(full.total_bytes(), 21_984_360_064 + 21_760_490_368);
        assert_eq!(full.memory, 48);
        assert_eq!(
            full.gguf_files_arg(),
            "Zen7-35B-A3B-Q4_K_M.gguf;Zen7-35B-A3B-PLE-Q8_0.gguf"
        );
    }

    #[test]
    fn the_pick_follows_memory() {
        assert_eq!(recommended(0).id, "zen-eco-3b-agent");
        assert_eq!(recommended(8 * GIB).id, "zen-eco-3b-agent");
        assert_eq!(recommended(16 * GIB).id, "zen-eco-3b-agent-q8");
        assert_eq!(recommended(24 * GIB).id, "zen7-mini");
        assert_eq!(recommended(32 * GIB).id, "zen7-mini");
        assert_eq!(recommended(48 * GIB).id, "zen7");
        assert_eq!(recommended(64 * GIB).id, "zen7");
        assert_eq!(recommended(128 * GIB).id, "zen7");
    }

    #[test]
    fn a_model_is_installed_only_when_its_file_is_whole() {
        let d = tempfile::tempdir().unwrap();
        let e = &MODELS[0];
        assert!(installed(d.path(), e).is_none());
        let dir = repo_dir(d.path(), e.repo);
        std::fs::create_dir_all(dir.join("snapshots/abc")).unwrap();
        std::fs::create_dir_all(dir.join("refs")).unwrap();
        std::fs::write(dir.join("refs/main"), "abc").unwrap();
        std::fs::write(dir.join("snapshots/abc").join(e.file), b"short").unwrap();
        assert!(installed(d.path(), e).is_none());
        let f = std::fs::File::create(dir.join("snapshots/abc").join(e.file)).unwrap();
        f.set_len(e.bytes).unwrap();
        assert!(installed(d.path(), e).is_some());
    }

    #[test]
    fn zen7_models_require_both_main_and_ple_gguf_to_be_installed() {
        for id in ["zen7-mini", "zen7"] {
            let d = tempfile::tempdir().unwrap();
            let e = find(id).unwrap();
            let ple = e.ple_file.unwrap();
            let dir = repo_dir(d.path(), e.repo);
            let snap = dir.join("snapshots/rev1");
            std::fs::create_dir_all(&snap).unwrap();
            std::fs::create_dir_all(dir.join("refs")).unwrap();
            std::fs::write(dir.join("refs/main"), "rev1").unwrap();

            // Neither file present.
            assert!(installed(d.path(), e).is_none(), "{id}: expected None when empty");

            // Main GGUF whole, PLE missing -> not installed.
            let mf = std::fs::File::create(snap.join(e.file)).unwrap();
            mf.set_len(e.bytes).unwrap();
            assert!(installed(d.path(), e).is_none(), "{id}: expected None without PLE");

            // Main GGUF whole, PLE truncated -> not installed.
            std::fs::write(snap.join(ple), b"short").unwrap();
            assert!(installed(d.path(), e).is_none(), "{id}: expected None with short PLE");

            // Both main GGUF and PLE GGUF whole -> installed.
            let pf = std::fs::File::create(snap.join(ple)).unwrap();
            pf.set_len(e.ple_bytes).unwrap();
            assert_eq!(installed(d.path(), e), Some(snap.join(e.file)));

            // Main GGUF truncated while PLE whole -> not installed.
            std::fs::write(snap.join(e.file), b"short").unwrap();
            assert!(installed(d.path(), e).is_none(), "{id}: expected None with short main");
        }
    }

    #[cfg(unix)]
    #[test]
    fn download_fetches_verifies_and_links_both_main_and_ple_with_combined_progress() {
        use std::net::TcpListener;

        let main_bytes = b"MAIN-GGUF-PAYLOAD-123456".to_vec();
        let ple_bytes = b"PLE-SHARD-PAYLOAD-7890".to_vec();
        let sha_of = |data: &[u8]| -> String {
            Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
        };
        let main_sha = sha_of(&main_bytes);
        let ple_sha = sha_of(&ple_bytes);
        let commit = "deadbeef0123456789abcdef0123456789abcdef";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let main_body = main_bytes.clone();
        let ple_body = ple_bytes.clone();
        let main_sha_srv = main_sha.clone();
        let ple_sha_srv = ple_sha.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf) else { continue };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/zenlm/test-zen7/resolve/main/model.gguf" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nx-repo-commit: {commit}\r\nx-linked-etag: \"{main_sha_srv}\"\r\nlocation: http://127.0.0.1:{port}/blobs/main\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if path == "/zenlm/test-zen7/resolve/main/model-PLE.gguf" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nx-repo-commit: {commit}\r\nx-linked-etag: \"{ple_sha_srv}\"\r\nlocation: http://127.0.0.1:{port}/blobs/ple\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if path == "/blobs/main" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        main_body.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(&main_body);
                } else if path == "/blobs/ple" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        ple_body.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(&ple_body);
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        });

        let entry = Entry {
            id: "test-zen7",
            name: "Test Zen 7",
            repo: "zenlm/test-zen7",
            file: "model.gguf",
            bytes: main_bytes.len() as u64,
            ple_file: Some("model-PLE.gguf"),
            ple_bytes: ple_bytes.len() as u64,
            memory: 24,
        };
        let hub_dir = tempfile::tempdir().unwrap();
        let reported = Arc::new(Mutex::new(Vec::new()));
        let reported_cb = Arc::clone(&reported);
        download_from(&format!("http://127.0.0.1:{port}"), hub_dir.path(), &entry, &move |done| {
            reported_cb.lock().unwrap().push(done);
        })
        .unwrap();

        assert!(installed(hub_dir.path(), &entry).is_some());
        let snap = repo_dir(hub_dir.path(), entry.repo).join("snapshots").join(commit);
        assert_eq!(std::fs::read(snap.join("model.gguf")).unwrap(), main_bytes);
        assert_eq!(std::fs::read(snap.join("model-PLE.gguf")).unwrap(), ple_bytes);

        let steps = reported.lock().unwrap().clone();
        assert!(steps.contains(&(main_bytes.len() as u64)), "steps: {steps:?}");
        assert_eq!(steps.last().copied(), Some(entry.total_bytes()));
    }
}
