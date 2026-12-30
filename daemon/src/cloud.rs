//! `/v1/*`: the local cloud host, the Go program the cluster runs, started as a
//! child on the first request that no other prefix claims and stopped when idle.
//!
//! The host listens on a private loopback port that `hanzod` picks; `hanzod`
//! forwards requests to that private port and holds the only local listener.
//! The host's at-rest key is made once per install in `<data>/hanzo/host/master.key`
//! (0600) and passed in its environment; `hanzod` never reads what the host seals.

use crate::paths;
use crate::pins::Pins;
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::Request;
use base64::Engine;
use std::io;
#[cfg(unix)]
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Child;
use tokio::sync::Mutex;

const MASTER_ENV: &str = "CLOUD_KMS_MASTER_KEY_REF";

/// Where a cloud that hanzod did not start is served, when something
/// registered one (`hanzo up`'s k3s VM). Loopback only.
pub type Upstream = Arc<std::sync::Mutex<Option<SocketAddr>>>;

pub struct Cloud {
    pub pins: Arc<Pins>,
    upstream: Upstream,
    child_addr: std::sync::Mutex<Option<SocketAddr>>,
    child: Mutex<Option<Child>>,
}

impl Cloud {
    async fn running_child(&self) -> Option<SocketAddr> {
        let alive = matches!(
            self.child.lock().await.as_mut().map(|c| c.try_wait()),
            Some(Ok(None))
        );
        if alive {
            *self.child_addr.lock().unwrap()
        } else {
            *self.child_addr.lock().unwrap() = None;
            None
        }
    }

    pub fn new(pins: Arc<Pins>, upstream: Upstream) -> Cloud {
        Cloud {
            pins,
            upstream,
            child_addr: std::sync::Mutex::new(None),
            child: Mutex::new(None),
        }
    }
}

fn state_dir() -> io::Result<PathBuf> {
    let d = paths::data().join("host");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// This install's at-rest key: 32 random bytes, base64, made once and never
/// replaced (a replaced key strands every store sealed under it).
fn install_key(state: &std::path::Path) -> io::Result<String> {
    let path = state.join("master.key");
    if !path.exists() {
        let mut bytes = [0u8; 32];
        #[cfg(unix)]
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        #[cfg(not(unix))]
        {
            use sha2::{Digest, Sha256};
            use std::collections::hash_map::RandomState;
            use std::hash::{BuildHasher, Hasher};
            let mut h = Sha256::new();
            for i in 0..8u64 {
                let mut rs = RandomState::new().build_hasher();
                rs.write_u64(i);
                h.update(rs.finish().to_le_bytes());
            }
            bytes.copy_from_slice(&h.finalize());
        }
        let key = base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        match o.open(&path) {
            Ok(mut f) => io::Write::write_all(&mut f, key.as_bytes())?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let k = std::fs::read_to_string(&path)?.trim().to_string();
    match base64::engine::general_purpose::STANDARD.decode(&k) {
        Ok(b) if b.len() == 32 => Ok(k),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not an at-rest key", path.display()),
        )),
    }
}

impl Subsystem for Cloud {
    fn name(&self) -> &'static str {
        "cloud"
    }
    fn prefix(&self) -> &'static str {
        "/v1"
    }
    fn idle(&self) -> Duration {
        Duration::from_secs(300)
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async move {
            // A registered upstream is the cloud: there is nothing to start.
            if self.upstream.lock().unwrap().is_some() {
                return Ok(());
            }
            let mut slot = self.child.lock().await;
            if let Some(mut old) = slot.take() {
                proc::terminate(&mut old, Duration::from_secs(5)).await;
            }
            *self.child_addr.lock().unwrap() = None;
            let bin = proc::find("hanzo-cloud").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "hanzo-cloud is not installed; run `hanzo upgrade cloud`",
                )
            })?;
            proc::owned_by_us_alone(&bin)?;
            self.pins.verify("hanzo-cloud", &bin).map_err(proc::refuse)?;
            let state = state_dir()?;
            let key = install_key(&state)?;
            let (http, health) = (proc::free_port()?, proc::free_port()?);
            let listen_addr: SocketAddr = ([127, 0, 0, 1], http).into();
            let log = std::fs::File::create(state.join("host.log"))?;
            let child = proc::bg_tokio_cmd(&bin)
                .arg("-listen")
                .arg(listen_addr.to_string())
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("HOME", dirs::home_dir().unwrap_or_default())
                .env("CLOUD_LISTEN", listen_addr.to_string())
                .env("CLOUD_HEALTH_LISTEN", format!("127.0.0.1:{health}"))
                .env("CLOUD_ENABLE_STAGED", "functions")
                .env("CLOUD_DATA_DIR", state.join("data"))
                .env(MASTER_ENV, key)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .kill_on_drop(true)
                .spawn()?;
            *slot = Some(child);
            let up = proc::until(Duration::from_secs(30), || async {
                let probe = Request {
                    method: "GET".into(),
                    target: "/healthz".into(),
                    headers: vec![],
                    body: vec![],
                };
                matches!(
                    crate::engine::fetch(listen_addr, &probe).await,
                    Ok(r) if (200..300).contains(&r.status)
                )
            })
            .await;
            if !up {
                if let Some(mut c) = slot.take() {
                    proc::terminate(&mut c, Duration::from_secs(2)).await;
                }
                return Err(io::Error::other(
                    "the local cloud host did not come up; see host/host.log",
                ));
            }
            *self.child_addr.lock().unwrap() = Some(listen_addr);
            Ok(())
        })
    }
    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let upstream = *self.upstream.lock().unwrap();
            if let Some(addr) = upstream {
                return match crate::engine::fetch(addr, &req).await {
                    Ok(r) => Ok(Reply::Whole(r)),
                    Err(e) => {
                        // The registered cloud is gone (`hanzo down`): forget it, and
                        // the next request starts hanzod's own host instead.
                        *self.upstream.lock().unwrap() = None;
                        Err(e)
                    }
                };
            }
            let addr = match self.running_child().await {
                Some(a) => a,
                None => {
                    self.start().await?;
                    self.child_addr
                        .lock()
                        .unwrap()
                        .ok_or_else(|| io::Error::other("cloud host address unavailable"))?
                }
            };
            Ok(Reply::Whole(crate::engine::fetch(addr, &req).await?))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            *self.child_addr.lock().unwrap() = None;
            if let Some(mut c) = self.child.lock().await.take() {
                proc::terminate(&mut c, Duration::from_secs(10)).await;
            }
        })
    }
}
