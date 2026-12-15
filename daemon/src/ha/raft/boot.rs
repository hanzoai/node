//! Engine selection and startup for hanzod.
//!
//! `<data_dir>/ha-engine` names the engine: absent means `legacy` (the
//! default, so shipping this code changes nothing), `raft` selects Raft, and
//! anything else, or an unreadable file, REFUSES to start: guessing the
//! engine over data the other engine owns would split the history.
//! Raft mode reads `<data_dir>/ha-raft.json`, which holds file paths only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::backend::RaftBackend;
use super::kinetls::ClientTls;
use super::node::{Node, NodeConfig};
use super::tcp::{TcpServer, TcpWire};
use super::tls::PeerTls;
use crate::ha::backend::StorageBackend;
use crate::ha::kine::{KineAdapter, KineServerHandle};
use crate::ha::store::MvccStore;

pub const ENGINE_FILE: &str = "ha-engine";
pub const CONFIG_FILE: &str = "ha-raft.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Legacy,
    Raft,
}

pub fn engine(data_dir: &Path) -> Result<Engine, String> {
    let path = data_dir.join(ENGINE_FILE);
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Engine::Legacy),
        Err(e) => Err(format!("{}: {e}; refusing to guess the HA engine", path.display())),
        Ok(s) => match s.trim() {
            "legacy" => Ok(Engine::Legacy),
            "raft" => Ok(Engine::Raft),
            other => Err(format!("{}: unknown engine {other:?} (want legacy or raft)", path.display())),
        },
    }
}

#[derive(Debug, Deserialize)]
struct TlsFiles {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// This member's id; must be a key of `members`.
    id: u64,
    /// member id -> peer address (host:port).
    members: BTreeMap<u64, String>,
    /// Where this member accepts peers.
    listen: String,
    /// Peer-port identity (`spiffe://hanzo/quasar/peer/<id>`).
    peer_tls: TlsFiles,
    /// Client-port server identity; clients present kine/rw or kine/ro.
    client_tls: TlsFiles,
}

/// Open the Raft engine: store, node, peer server and the TLS etcd port.
pub async fn open(
    data_dir: &Path,
    kine_listen: &str,
    metrics_listen: &str,
) -> Result<(Arc<dyn StorageBackend>, KineServerHandle), String> {
    let path = data_dir.join(CONFIG_FILE);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg: Config = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if !cfg.members.contains_key(&cfg.id) {
        return Err(format!("{}: id {} is not in members", path.display(), cfg.id));
    }
    let ids: Vec<u64> = cfg.members.keys().copied().collect();
    if ids.len() < 3 || ids.len() % 2 == 0 {
        return Err("raft members must be an odd number, at least three".into());
    }
    let peer = PeerTls::load(cfg.id, &ids, &cfg.peer_tls.ca, &cfg.peer_tls.cert, &cfg.peer_tls.key)?;
    let client = ClientTls::load(&cfg.client_tls.ca, &cfg.client_tls.cert, &cfg.client_tls.key)?;

    let dir = data_dir.to_path_buf();
    let store = tokio::task::spawn_blocking(move || MvccStore::open(&dir, true))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("open store: {e}"))?;
    let wire = TcpWire::new(peer.clone(), cfg.members.clone(), Duration::from_secs(2));
    let node = Node::start(NodeConfig::new(cfg.id, ids), store.clone(), wire)
        .await
        .map_err(|e| format!("start raft: {e}"))?;
    let server = TcpServer::start(&cfg.listen, peer, node.clone())
        .await
        .map_err(|e| format!("peer listen {}: {e}", cfg.listen))?;

    let backend = RaftBackend::new(node, store);
    backend.attach_server(server);
    backend.start().await.map_err(|e| e.to_string())?;
    let adapter = KineAdapter::new(backend.clone() as Arc<dyn StorageBackend>);
    let handle = match adapter.serve_tls(kine_listen, metrics_listen, client).await {
        Ok(h) => h,
        Err(e) => {
            backend.stop().await;
            return Err(e);
        }
    };
    Ok((backend as Arc<dyn StorageBackend>, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::raft::kine_tests::{channel, client_cfg, put, range};
    use crate::ha::raft::tls_tests::{install, peer_uri, Ca};
    use std::net::TcpListener;

    fn port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn engine_file_absent_is_legacy_and_garbage_refuses() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(engine(d.path()), Ok(Engine::Legacy));
        std::fs::write(d.path().join(ENGINE_FILE), "raft\n").unwrap();
        assert_eq!(engine(d.path()), Ok(Engine::Raft));
        std::fs::write(d.path().join(ENGINE_FILE), "legacy").unwrap();
        assert_eq!(engine(d.path()), Ok(Engine::Legacy));
        std::fs::write(d.path().join(ENGINE_FILE), "raf").unwrap();
        assert!(engine(d.path()).is_err(), "a typo must not fall back to legacy");
        std::fs::remove_file(d.path().join(ENGINE_FILE)).unwrap();
        std::fs::create_dir(d.path().join(ENGINE_FILE)).unwrap();
        assert!(engine(d.path()).is_err(), "an unreadable file must not fall back to legacy");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_members_boot_from_config_and_serve_tls_clients() {
        let ca = Ca::new("boot-ca");
        let root = tempfile::tempdir().unwrap();
        let ids = [1u64, 2, 3];
        let peers: BTreeMap<u64, String> = ids.iter().map(|i| (*i, format!("127.0.0.1:{}", port()))).collect();
        let kines: BTreeMap<u64, String> = ids.iter().map(|i| (*i, format!("127.0.0.1:{}", port()))).collect();
        let mut handles = Vec::new();
        let mut backends = Vec::new();
        for id in ids {
            let dir = root.path().join(format!("d{id}"));
            std::fs::create_dir_all(&dir).unwrap();
            let pf = install(&dir, "peer", &ca.pem(), &ca.leaf(&[&peer_uri(id)], false));
            let cf = install(&dir, "client", &ca.pem(), &ca.leaf(&[&peer_uri(id)], false));
            let cfg = serde_json::json!({
                "id": id,
                "members": peers.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<BTreeMap<_, _>>(),
                "listen": peers[&id],
                "peer_tls": {"ca": pf.ca, "cert": pf.cert, "key": pf.key},
                "client_tls": {"ca": cf.ca, "cert": cf.cert, "key": cf.key},
            });
            std::fs::write(dir.join(CONFIG_FILE), cfg.to_string()).unwrap();
            std::fs::write(dir.join(ENGINE_FILE), "raft").unwrap();
            assert_eq!(engine(&dir), Ok(Engine::Raft));
            let (b, h) = open(&dir, &kines[&id], "0").await.unwrap();
            backends.push(b);
            handles.push(h);
        }
        let rw = ca.leaf(&["spiffe://hanzo/kine/rw/k3s"], false);
        let ro = ca.leaf(&["spiffe://hanzo/kine/ro/probe"], false);
        // Write through member 1's client port, read through member 3's.
        let a1 = handles[0].grpc_addr;
        let a3 = handles[2].grpc_addr;
        let mut wrote = false;
        for _ in 0..80 {
            let ch = channel(a1, client_cfg(&rw)).await.unwrap();
            match put(ch, "/registry/boot").await {
                Ok(_) => {
                    wrote = true;
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            }
        }
        assert!(wrote, "no write was accepted by the booted cluster");
        let ch = channel(a3, client_cfg(&ro)).await.unwrap();
        let got = range(ch.clone(), "/registry/boot").await.unwrap();
        assert_eq!(got.kvs.len(), 1, "write through member 1 not visible through member 3");
        assert_eq!(put(ch, "/registry/nope").await.unwrap_err().code(), tonic::Code::PermissionDenied);
        for b in backends {
            b.stop().await;
        }
    }
}
