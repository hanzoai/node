//! Process-level proof that the engine lifecycle is independent of `hanzod`: the real
//! `hanzod` binary serves while its engine child is loaded, reloaded (including racing
//! reloads) and unloaded through authenticated routes. The control plane (`/healthz`,
//! `/readyz`, `/metrics`, `/v1/ha`) is polled every 20 ms throughout; the daemon pid never
//! changes and no poll fails. The "engine" is this test binary behind a shell shim.
//!
//! Auth is real: `hanzod` verifies an ML-DSA-65 bearer against a local OIDC discovery server.
#![cfg(unix)]

use base64::Engine as _;
use ml_dsa::{MlDsa65, Seed, SigningKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// One HTTP/1.1 request with `Connection: close`; returns (status, body).
fn http(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(300))).ok()?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text.split_whitespace().nth(1)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Some((status, body))
}

/// A local OIDC provider: discovery + JWKS for one ML-DSA-65 key.
fn oidc(public: String) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mut buf = [0u8; 2048];
            let n = c.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if head.starts_with("GET /.well-known/openid-configuration") {
                format!(r#"{{"issuer":"http://127.0.0.1:{port}","jwks_uri":"http://127.0.0.1:{port}/jwks"}}"#)
            } else {
                format!(r#"{{"keys":[{{"kty":"MLDSA","alg":"MLDSA65","use":"sig","kid":"k","x":"{public}"}}]}}"#)
            };
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

/// A compact JWS signed ML-DSA-65 with the empty context, as IAM issues.
fn token(seed: &[u8; 32], issuer: &str, owner: &str) -> String {
    let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    let header = serde_json::json!({ "alg": "MLDSA65", "kid": "k", "typ": "JWT" });
    let claims = serde_json::json!({ "iss": issuer, "exp": exp, "owner": owner, "name": "node-admin" });
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
    let sig = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
        .expanded_key()
        .sign_deterministic(input.as_bytes(), &[])
        .unwrap();
    format!("{input}.{}", b64(sig.encode().as_slice()))
}

/// Engine children of `pid`. `hanzod` also spawns short-lived helpers (the token command), so
/// only processes running the fake engine (this test binary) count.
fn children(pid: u32) -> Vec<u32> {
    let me = std::env::current_exe().unwrap().display().to_string();
    let o = Command::new("pgrep").args(["-P", &pid.to_string()]).output().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .filter(|c| {
            let ps = Command::new("ps").args(["-o", "command=", "-p", &c.to_string()]).output().unwrap();
            String::from_utf8_lossy(&ps.stdout).contains(&me)
        })
        .collect()
}

fn alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        for _ in 0..100 {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The fake engine, entered by the shim; a no-op in a normal test run.
#[test]
fn fake_engine() {
    let Ok(port) = std::env::var("FAKE_ENGINE_PORT") else { return };
    let l = TcpListener::bind(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
    for c in l.incoming() {
        let Ok(mut c) = c else { continue };
        let mut buf = [0u8; 4096];
        let n = c.read(&mut buf).unwrap_or(0);
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        // Drain the body: closing with unread bytes resets the connection.
        let _ = c.set_read_timeout(Some(Duration::from_millis(30)));
        while matches!(c.read(&mut buf), Ok(k) if k > 0) {}
        let line = head.lines().next().unwrap_or("");
        let (status, body) = if line.starts_with("GET /health") {
            (200, "ok")
        } else if line.starts_with("GET /v1/models") {
            (200, r#"{"data":[{"id":"fake"}]}"#)
        } else if line.starts_with("POST /v1/chat/completions") {
            (200, r#"{"choices":[{"message":{"content":"p"}}]}"#)
        } else {
            (404, "")
        };
        let _ = write!(
            c,
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }
}

#[test]
fn reload_never_interrupts_the_control_plane() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("data");
    let bin = home.join(".hanzo").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&data).unwrap();

    let shim = bin.join("hanzo-engine");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/sh\nexec \"{}\" --exact fake_engine --nocapture --test-threads=1\n",
            std::env::current_exe().unwrap().display()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let model = tmp.path().join("fake-model.gguf");
    std::fs::write(&model, b"").unwrap();

    let mut seed = [0u8; 32];
    SystemRandom::new().fill(&mut seed).unwrap();
    let public = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed)).expanded_key().verifying_key().encode();
    let oidc_port = oidc(b64(public.as_slice()));
    let origin = format!("http://127.0.0.1:{oidc_port}");
    let bearer = token(&seed, &origin, "acme");
    let other_org = token(&seed, &origin, "other");
    let token_file = tmp.path().join("token");
    std::fs::write(&token_file, &bearer).unwrap();

    let (http_port, engine_port) = (free_port(), free_port());
    std::fs::write(
        data.join("hanzod.json"),
        serde_json::to_vec(&serde_json::json!({
            "signin_origin": origin,
            "http_addr": format!("127.0.0.1:{http_port}"),
            "engine": {
                "bin": shim, "port": engine_port, "autostart": false,
                "env": { "FAKE_ENGINE_PORT": engine_port.to_string() },
            },
        }))
        .unwrap(),
    )
    .unwrap();

    let log = std::fs::File::create(tmp.path().join("hanzod.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hanzod"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("HANZO_DATA_DIR", &data)
        .env("HANZO_TOKEN_COMMAND", format!("cat {}", token_file.display()))
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let daemon_pid = child.id();
    let _daemon = Daemon(child);

    let up = Instant::now();
    while !matches!(http(http_port, "GET", "/healthz", &[], ""), Some((200, _))) {
        assert!(up.elapsed() < Duration::from_secs(60), "hanzod never came up");
        std::thread::sleep(Duration::from_millis(100));
    }

    let auth = format!("Bearer {bearer}");
    let m = model.display().to_string();
    let load = http(
        http_port,
        "POST",
        "/v1/engine/load",
        &[("Authorization", &auth)],
        &serde_json::json!({ "model": m }).to_string(),
    )
    .unwrap();
    assert_eq!(load.0, 200, "{}", load.1);

    // Anonymous and wrong-org callers cannot touch the lifecycle; reads stay open.
    for sub in ["load", "unload", "reload", "restart"] {
        let r = http(http_port, "POST", &format!("/v1/engine/{sub}"), &[], "{}").unwrap();
        assert_eq!(r.0, 401, "anonymous {sub}: {}", r.1);
    }
    // A valid token from another org is not the node owner: refused before any lifecycle runs.
    for sub in ["load", "unload", "reload"] {
        let r = http(
            http_port,
            "POST",
            &format!("/v1/engine/{sub}"),
            &[("Authorization", &format!("Bearer {other_org}"))],
            "{}",
        )
        .unwrap();
        assert_eq!(r.0, 401, "other-org {sub}: {}", r.1);
    }
    assert_eq!(http(http_port, "GET", "/v1/engine/status", &[], "").unwrap().0, 200);

    let baseline = http(http_port, "GET", "/metrics", &[], "").unwrap().1;
    let running_before: Vec<String> = baseline
        .lines()
        .filter(|l| l.starts_with("hanzod_subsystem_running{") && l.ends_with(" 1") && !l.contains("name=\"engine\""))
        .map(str::to_owned)
        .collect();
    assert!(!running_before.is_empty(), "no resident subsystems in {baseline}");

    // Poll the control plane every 20 ms while the engine is reloaded.
    let stop = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(Mutex::new(Vec::<String>::new()));
    let worst = Arc::new(Mutex::new(Duration::ZERO));
    let polls = Arc::new(Mutex::new(0u64));
    let poller = {
        let (stop, failures, worst, polls) = (stop.clone(), failures.clone(), worst.clone(), polls.clone());
        let before = running_before.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for path in ["/healthz", "/readyz", "/metrics", "/v1/ha/health"] {
                    let t = Instant::now();
                    let r = http(http_port, "GET", path, &[], "");
                    let dt = t.elapsed();
                    {
                        let mut w = worst.lock().unwrap();
                        *w = (*w).max(dt);
                    }
                    *polls.lock().unwrap() += 1;
                    match r {
                        // This engine-only fixture has no HA member. Its health
                        // must stay explicitly disabled throughout every reload.
                        Some((code, body)) if path == "/v1/ha/health" => {
                            let data = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
                            if code != 503 || data["mode"] != "disabled" || data["ok"] != false {
                                failures.lock().unwrap().push(format!("{path}: {code} {body}"));
                            }
                        }
                        Some((200, body)) => {
                            if path == "/metrics" {
                                for line in &before {
                                    if !body.contains(line.as_str()) {
                                        failures.lock().unwrap().push(format!("subsystem went down: {line}"));
                                    }
                                }
                            }
                        }
                        other => failures.lock().unwrap().push(format!("{path}: {other:?}")),
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };

    let reload = |model: &str| {
        http(
            http_port,
            "POST",
            "/v1/engine/reload",
            &[("Authorization", &auth)],
            &serde_json::json!({ "model": model }).to_string(),
        )
        .unwrap()
    };
    let engine_pids = |_: ()| children(daemon_pid);

    let mut seen = vec![engine_pids(())];
    for _ in 0..3 {
        let r = reload(&m);
        assert_eq!(r.0, 200, "{}", r.1);
        seen.push(engine_pids(()));
    }
    // Racing reloads: all settle, each is 200 or superseded (409), one engine remains.
    let racers: Vec<_> = (0..4)
        .map(|_| {
            let (auth, m) = (auth.clone(), m.clone());
            std::thread::spawn(move || {
                http(
                    http_port,
                    "POST",
                    "/v1/engine/reload",
                    &[("Authorization", &auth)],
                    &serde_json::json!({ "model": m }).to_string(),
                )
                .unwrap()
            })
        })
        .collect();
    let results: Vec<_> = racers.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(results.iter().all(|r| r.0 == 200 || r.0 == 409), "{results:?}");
    assert!(results.iter().any(|r| r.0 == 200), "{results:?}");
    assert_eq!(children(daemon_pid).len(), 1, "exactly one engine after racing reloads");

    let unload = http(http_port, "POST", "/v1/engine/unload", &[("Authorization", &auth)], "{}").unwrap();
    assert_eq!(unload.0, 200, "{}", unload.1);
    assert!(children(daemon_pid).is_empty(), "no engine child (or zombie) after unload");

    stop.store(true, Ordering::Relaxed);
    poller.join().unwrap();

    let old: Vec<u32> = seen.iter().flatten().copied().collect();
    assert!(!old.is_empty(), "never observed an engine child");
    for pid in &old {
        assert!(!alive(*pid), "engine pid {pid} leaked (zombie or running)");
    }
    assert!(alive(daemon_pid), "hanzod must have stayed up");
    let f = failures.lock().unwrap();
    assert!(f.is_empty(), "control plane faltered: {:?}", &f[..f.len().min(5)]);
    let polled = *polls.lock().unwrap();
    assert!(polled >= 40, "only {polled} control-plane polls");
    let slowest = *worst.lock().unwrap();
    assert!(slowest < Duration::from_secs(1), "control plane stalled for {slowest:?}");
    eprintln!("control plane: {polled} polls, 0 failures, slowest {slowest:?}");
}
