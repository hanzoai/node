//! The Raft wire over TCP + mutual TLS 1.3, ZAP-framed.
//!
//! Every connection is TLS or it is closed: there is no plaintext listener and
//! no dial that falls back. The sender id handed to `Node::serve` is read from
//! the peer certificate after the handshake; the frame carries none.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::net::Wire;
use super::node::Node;
use super::tls::{peer_id, server_name, PeerTls};
use crate::ha::zap::{read_frame_async, write_frame_async, ZapFrame};

const MSG_REQ: u8 = 0x30;
const MSG_RESP: u8 = 0x31;
const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(120);
const POOL: usize = 4;

type Conn = BufReader<tokio_rustls::TlsStream<TcpStream>>;

pub struct TcpWire {
    tls: Arc<PeerTls>,
    addrs: BTreeMap<u64, String>,
    rpc_timeout: Duration,
    seq: AtomicU32,
    pools: Mutex<HashMap<u64, Vec<Conn>>>,
}

impl TcpWire {
    pub fn new(tls: Arc<PeerTls>, addrs: BTreeMap<u64, String>, rpc_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            tls,
            addrs,
            rpc_timeout,
            seq: AtomicU32::new(1),
            pools: Mutex::new(HashMap::new()),
        })
    }

    async fn dial(&self, to: u64) -> io::Result<Conn> {
        let addr = self
            .addrs
            .get(&to)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address for member {to}")))?;
        let tcp = tokio::time::timeout(self.rpc_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dial timed out"))??;
        let _ = tcp.set_nodelay(true);
        let connector = self.tls.connector().map_err(io::Error::other)?;
        let tls = tokio::time::timeout(HANDSHAKE, connector.connect(server_name(to), tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?
            .map_err(|e| {
                self.tls.rejected.fetch_add(1, Ordering::Relaxed);
                e
            })?;
        Ok(BufReader::with_capacity(64 * 1024, tokio_rustls::TlsStream::Client(tls)))
    }

    async fn exchange(conn: &mut Conn, frame: &ZapFrame) -> io::Result<ZapFrame> {
        write_frame_async(conn.get_mut(), frame).await?;
        conn.get_mut().flush().await?;
        match read_frame_async(conn).await? {
            Some((resp, _)) => Ok(resp),
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed")),
        }
    }
}

#[tonic::async_trait]
impl Wire for TcpWire {
    async fn call(&self, to: u64, req: Vec<u8>) -> io::Result<Vec<u8>> {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let frame = ZapFrame { msg_type: MSG_REQ, flags: 0, req_id: id, payload: req };
        for attempt in 0..2 {
            let pooled = if attempt == 0 { self.pools.lock().unwrap().get_mut(&to).and_then(Vec::pop) } else { None };
            let mut conn = match pooled {
                Some(c) => c,
                None => self.dial(to).await?,
            };
            let res = tokio::time::timeout(self.rpc_timeout, Self::exchange(&mut conn, &frame)).await;
            match res {
                Ok(Ok(resp)) if resp.msg_type == MSG_RESP && resp.req_id == id => {
                    let mut pools = self.pools.lock().unwrap();
                    let list = pools.entry(to).or_default();
                    if list.len() < POOL {
                        list.push(conn);
                    }
                    return Ok(resp.payload);
                }
                Ok(Ok(_)) => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected frame")),
                // A pooled connection may have been closed by the peer: redial
                // once. A fresh connection that fails is a real failure.
                Ok(Err(e)) if attempt == 1 => return Err(e),
                Ok(Err(_)) => {}
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "rpc timed out")),
            }
        }
        Err(io::Error::other("rpc failed"))
    }
}

/// Accept peer connections and hand each request to the node.
pub struct TcpServer {
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TcpServer {
    pub async fn start(listen: &str, tls: Arc<PeerTls>, node: Arc<Node>) -> io::Result<Self> {
        let ln = TcpListener::bind(listen).await?;
        let addr = ln.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = ln.accept().await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let (tls, node) = (tls.clone(), node.clone());
                tokio::spawn(async move {
                    let _ = tcp.set_nodelay(true);
                    let Ok(acceptor) = tls.acceptor() else { return };
                    let hs = tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await;
                    let stream = match hs {
                        Ok(Ok(s)) => s,
                        _ => {
                            tls.rejected.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    };
                    // The verifier already checked the role and the member set;
                    // this is where the id the node will trust is taken.
                    let from = match stream.get_ref().1.peer_certificates().and_then(|c| c.first()) {
                        Some(leaf) => match peer_id(leaf) {
                            Ok(id) => id,
                            Err(_) => return,
                        },
                        None => return,
                    };
                    let mut br = BufReader::with_capacity(64 * 1024, tokio_rustls::TlsStream::Server(stream));
                    loop {
                        let req = match tokio::time::timeout(IDLE, read_frame_async(&mut br)).await {
                            Ok(Ok(Some((f, _)))) if f.msg_type == MSG_REQ => f,
                            _ => return,
                        };
                        let out = node.serve(from, &req.payload).await;
                        let resp = ZapFrame { msg_type: MSG_RESP, flags: 0, req_id: req.req_id, payload: out };
                        let sent = async {
                            write_frame_async(br.get_mut(), &resp).await?;
                            br.get_mut().flush().await
                        }
                        .await;
                        if sent.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn stop(&self) {
        self.task.abort();
    }
}
