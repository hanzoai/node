//! Pure Binary Zero-Copy ZAP (`ZAP\0` v2) RPC frames, router envelopes, and
//! RFC 6455 Binary WebSocket (`OP_BIN = 0x2`) transport.
//!
//! Powered by `hanzoai/zap` (`::zap::rpc` & `::zap::ws::tokio_ws`) — zero duplicate
//! SHA-1, Base64, RFC 6455 WebSocket, or router-envelope code, and zero `ZAP-HTTP`.

use std::io;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

pub use ::zap::ws::tokio_ws::{
    accept as ws_server_accept, accept_headers as ws_server_accept_headers,
    connect_handshake as ws_client_handshake, read_bin_into as ws_read_bin_into,
    write_client_bin as ws_write_client_bin, write_server_bin as ws_write_server_bin,
    write_server_frame as ws_write_server_frame,
};
pub use ::zap::ws::{
    accept_key as ws_accept_key, apply_mask_in_place as apply_ws_mask_in_place, base64_encode,
    OP_BIN as WS_OP_BIN, OP_CLOSE as WS_OP_CLOSE, OP_CONT as WS_OP_CONT, OP_PING as WS_OP_PING,
    OP_PONG as WS_OP_PONG, OP_TEXT as WS_OP_TEXT,
};

pub const MAGIC: &[u8; 4] = b"ZAP\0";
pub const HEADER: usize = 16;
pub const VERSION_2: u16 = 2;
pub const MAX_FRAME: u32 = 64 << 20;

pub const FRAME_RPC_REQ: u16 = 0x10;
pub const FRAME_RPC_RESP: u16 = 0x11;
pub const FRAME_HEAD: u16 = 0x12;
pub const FRAME_DATA: u16 = 0x13;
pub const FRAME_END: u16 = 0x14;
pub const FRAME_ROUTER: u16 = ::zap::rpc::MSG_TYPE_ROUTER_BASE;

const REQ_ROOT_SIZE: usize = 40;
const REQ_ROOT_WITH_META: usize = 48;
const REQ_FLAG_HAS_META: u8 = 1 << 0;
const RESP_ROOT_SIZE: usize = 24;
const CHUNK_ROOT_SIZE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// The path without its query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
    pub fn bearer(&self) -> Option<&str> {
        self.header("authorization")?.strip_prefix("Bearer ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, v: &serde_json::Value) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(v).unwrap_or_default(),
        }
    }
    pub fn error(status: u16, why: &str) -> Response {
        Response::json(status, &serde_json::json!({ "error": why }))
    }
}

#[inline]
pub fn frame_type(f: &[u8]) -> Option<u16> {
    if f.len() < HEADER || &f[0..4] != MAGIC {
        return None;
    }
    Some(u16::from_le_bytes([f[6], f[7]]) >> 8)
}

#[inline]
fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

#[inline]
const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[inline]
fn verb_code(method: &str) -> Option<u8> {
    match method {
        m if m.eq_ignore_ascii_case("GET") => Some(0),
        m if m.eq_ignore_ascii_case("POST") => Some(1),
        m if m.eq_ignore_ascii_case("PUT") => Some(2),
        m if m.eq_ignore_ascii_case("DELETE") => Some(3),
        m if m.eq_ignore_ascii_case("PATCH") => Some(4),
        m if m.eq_ignore_ascii_case("HEAD") => Some(5),
        m if m.eq_ignore_ascii_case("OPTIONS") => Some(6),
        _ => None,
    }
}

#[inline]
fn verb_name(code: u8) -> io::Result<&'static str> {
    match code {
        0 => Ok("GET"),
        1 => Ok("POST"),
        2 => Ok("PUT"),
        3 => Ok("DELETE"),
        4 => Ok("PATCH"),
        5 => Ok("HEAD"),
        6 => Ok("OPTIONS"),
        _ => Err(bad("unknown ZAP verb code")),
    }
}

fn valid_v2(f: &[u8], min_root: usize) -> io::Result<(usize, usize)> {
    if f.len() < HEADER || &f[0..4] != MAGIC {
        return Err(bad("not a ZAP frame"));
    }
    let version = u16::from_le_bytes([f[4], f[5]]);
    if version != VERSION_2 {
        return Err(bad("unsupported ZAP frame version (expected v2)"));
    }
    let root = u32::from_le_bytes([f[8], f[9], f[10], f[11]]) as usize;
    let size = u32::from_le_bytes([f[12], f[13], f[14], f[15]]) as usize;
    if size < HEADER || size > f.len() || root < HEADER || (root & 7) != 0 || root + min_root > size
    {
        return Err(bad("frame geometry"));
    }
    Ok((root, size))
}

fn read_var(f: &[u8], size: usize, slot: usize) -> io::Result<&[u8]> {
    if slot + 8 > size {
        return Err(bad("slot past frame"));
    }
    let rel = u32::from_le_bytes(f[slot..slot + 4].try_into().unwrap()) as usize;
    let len = u32::from_le_bytes(f[slot + 4..slot + 8].try_into().unwrap()) as usize;
    if rel == 0 {
        if len != 0 {
            return Err(bad("null slot with non-zero length"));
        }
        return Ok(&[]);
    }
    let start = slot.checked_add(rel).ok_or_else(|| bad("overflow"))?;
    let end = start.checked_add(len).ok_or_else(|| bad("overflow"))?;
    if start < HEADER || end > size {
        return Err(bad("field past frame"));
    }
    Ok(&f[start..end])
}

fn put_var(f: &mut Vec<u8>, slot: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = f.len();
    f.extend_from_slice(data);
    patch_len(f, slot, start, data.len());
}

fn patch_len(f: &mut [u8], slot: usize, start: usize, len: usize) {
    if len == 0 {
        f[slot..slot + 8].fill(0);
        return;
    }
    let rel = (start - slot) as u32;
    let l = len as u32;
    f[slot..slot + 4].copy_from_slice(&rel.to_le_bytes());
    f[slot + 4..slot + 8].copy_from_slice(&l.to_le_bytes());
}

fn meta_in(raw: &[u8]) -> io::Result<Vec<(String, String)>> {
    if raw.is_empty() {
        return Ok(vec![]);
    }
    let u16at = |at: usize| -> io::Result<usize> {
        raw.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or_else(|| bad("truncated meta"))
    };
    let count = u16at(0)?;
    let mut at = 2;
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count.min(256) {
        let kl = u16at(at)?;
        let k = raw
            .get(at + 2..at + 2 + kl)
            .ok_or_else(|| bad("truncated meta key"))?;
        at += 2 + kl;
        let vl = u16at(at)?;
        let v = raw
            .get(at + 2..at + 2 + vl)
            .ok_or_else(|| bad("truncated meta val"))?;
        at += 2 + vl;
        let ks = std::str::from_utf8(k).map_err(|_| bad("invalid UTF-8 meta key"))?;
        let vs = std::str::from_utf8(v).map_err(|_| bad("invalid UTF-8 meta val"))?;
        out.push((ks.to_owned(), vs.to_owned()));
    }
    Ok(out)
}

fn meta_out<'a, I>(f: &mut Vec<u8>, slot: usize, items: I)
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let start = f.len();
    f.extend_from_slice(&0u16.to_le_bytes());
    let mut count: u16 = 0;
    for (k, v) in items.into_iter().take(256) {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(u16::MAX as usize);
        let vl = vb.len().min(u16::MAX as usize);
        f.extend_from_slice(&(kl as u16).to_le_bytes());
        f.extend_from_slice(&kb[..kl]);
        f.extend_from_slice(&(vl as u16).to_le_bytes());
        f.extend_from_slice(&vb[..vl]);
        count += 1;
    }
    if count == 0 {
        f.truncate(start);
        return;
    }
    f[start..start + 2].copy_from_slice(&count.to_le_bytes());
    let len = f.len() - start;
    patch_len(f, slot, start, len);
}

fn begin_v2(kind: u16, root_bytes: usize, extra_cap: usize) -> Vec<u8> {
    let fixed = HEADER + align8(root_bytes);
    let mut f = Vec::with_capacity(fixed + extra_cap);
    f.extend_from_slice(MAGIC);
    f.extend_from_slice(&VERSION_2.to_le_bytes());
    f.extend_from_slice(&(kind << 8).to_le_bytes());
    f.extend_from_slice(&(HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.resize(fixed, 0);
    f
}

fn finish_aligned(mut f: Vec<u8>) -> Vec<u8> {
    let padded = align8(f.len());
    f.resize(padded, 0);
    let size = f.len() as u32;
    f[12..16].copy_from_slice(&size.to_le_bytes());
    f
}

/// Encode a pure binary `ZAP\0` v2 `FRAME_RPC_REQ (0x10)` frame matching `hanzo` CLI byte-for-byte.
pub fn encode_rpc_request(
    req_id: u32,
    method: &str,
    target: &str,
    bearer: &str,
    org: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = begin_v2(
        FRAME_RPC_REQ,
        REQ_ROOT_SIZE,
        target.len() + bearer.len() + org.len() + payload.len() + 8,
    );
    f[HEADER] = verb_code(method).unwrap_or(0);
    f[HEADER + 4..HEADER + 8].copy_from_slice(&req_id.to_le_bytes());
    put_var(&mut f, HEADER + 8, target.as_bytes());
    put_var(&mut f, HEADER + 16, bearer.as_bytes());
    put_var(&mut f, HEADER + 24, org.as_bytes());
    put_var(&mut f, HEADER + 32, payload);
    finish_aligned(f)
}

pub fn encode_request(r: &Request) -> Vec<u8> {
    encode_request_with_id(1, r)
}

pub fn encode_request_with_id(req_id: u32, r: &Request) -> Vec<u8> {
    let mut bearer = "";
    let mut org = "";
    let mut extra: Vec<(&str, &str)> = Vec::new();
    for (k, v) in &r.headers {
        if k.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = v.strip_prefix("Bearer ") {
                if bearer.is_empty() {
                    bearer = tok;
                    continue;
                }
            }
        } else if k.eq_ignore_ascii_case("x-org-id") && org.is_empty() {
            org = v.as_str();
            continue;
        }
        extra.push((k.as_str(), v.as_str()));
    }
    let custom_verb = verb_code(&r.method).is_none();
    if custom_verb {
        extra.push((":method", r.method.as_str()));
    }
    if extra.is_empty() {
        return encode_rpc_request(req_id, &r.method, &r.target, bearer, org, &r.body);
    }
    let meta_cap: usize = 2 + extra
        .iter()
        .take(256)
        .map(|(k, v)| 4 + k.len() + v.len())
        .sum::<usize>();
    let mut f = begin_v2(
        FRAME_RPC_REQ,
        REQ_ROOT_WITH_META,
        r.target.len() + bearer.len() + org.len() + r.body.len() + meta_cap + 8,
    );
    f[HEADER] = verb_code(&r.method).unwrap_or(0);
    f[HEADER + 1] = REQ_FLAG_HAS_META;
    f[HEADER + 4..HEADER + 8].copy_from_slice(&req_id.to_le_bytes());
    put_var(&mut f, HEADER + 8, r.target.as_bytes());
    put_var(&mut f, HEADER + 16, bearer.as_bytes());
    put_var(&mut f, HEADER + 24, org.as_bytes());
    put_var(&mut f, HEADER + 32, &r.body);
    meta_out(&mut f, HEADER + 40, extra);
    finish_aligned(f)
}

pub fn decode_request(f: &[u8]) -> io::Result<Request> {
    decode_request_with_id(f).map(|(_, r)| r)
}

pub fn decode_request_with_id(f: &[u8]) -> io::Result<(u32, Request)> {
    if frame_type(f) != Some(FRAME_RPC_REQ) {
        return Err(bad("not a pure binary ZAP v2 FRAME_RPC_REQ (0x10)"));
    }
    let (root, size) = valid_v2(f, REQ_ROOT_SIZE)?;
    let verb = verb_name(f[root])?;
    let flags = f[root + 1];
    let req_id = u32::from_le_bytes(f[root + 4..root + 8].try_into().unwrap());
    let text = |slot: usize| -> io::Result<&str> {
        std::str::from_utf8(read_var(f, size, root + slot)?).map_err(|_| bad("invalid UTF-8"))
    };
    let target = text(8)?.to_owned();
    let bearer = text(16)?;
    let org = text(24)?;
    let body = read_var(f, size, root + 32)?.to_vec();

    let mut headers = Vec::new();
    if !bearer.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {bearer}")));
    }
    if !org.is_empty() {
        headers.push(("X-Org-Id".into(), org.to_owned()));
    }
    let mut method = verb.to_owned();
    if (flags & REQ_FLAG_HAS_META) != 0 {
        if root + REQ_ROOT_WITH_META > size {
            return Err(bad("truncated request meta slot"));
        }
        for (k, v) in meta_in(read_var(f, size, root + 40)?)? {
            if k == ":method" {
                method = v;
            } else {
                headers.push((k, v));
            }
        }
    }
    Ok((
        req_id,
        Request {
            method,
            target,
            headers,
            body,
        },
    ))
}

pub fn encode_response(r: &Response) -> Vec<u8> {
    encode_response_for(1, r)
}

pub fn encode_response_for(req_id: u32, r: &Response) -> Vec<u8> {
    let meta_cap: usize = if r.headers.is_empty() {
        0
    } else {
        2 + r
            .headers
            .iter()
            .take(256)
            .map(|(k, v)| 4 + k.len() + v.len())
            .sum::<usize>()
    };
    let mut f = begin_v2(FRAME_RPC_RESP, RESP_ROOT_SIZE, r.body.len() + meta_cap + 8);
    f[HEADER..HEADER + 2].copy_from_slice(&r.status.to_le_bytes());
    f[HEADER + 4..HEADER + 8].copy_from_slice(&req_id.to_le_bytes());
    meta_out(
        &mut f,
        HEADER + 8,
        r.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    );
    put_var(&mut f, HEADER + 16, &r.body);
    finish_aligned(f)
}

pub fn decode_response(f: &[u8]) -> io::Result<Response> {
    if frame_type(f) != Some(FRAME_RPC_RESP) {
        return Err(bad("not a pure binary ZAP v2 FRAME_RPC_RESP (0x11)"));
    }
    let (root, size) = valid_v2(f, RESP_ROOT_SIZE)?;
    Ok(Response {
        status: u16::from_le_bytes([f[root], f[root + 1]]),
        headers: meta_in(read_var(f, size, root + 8)?)?,
        body: read_var(f, size, root + 16)?.to_vec(),
    })
}

pub fn encode_head(status: u16, headers: &[(String, String)]) -> Vec<u8> {
    let meta_cap: usize = if headers.is_empty() {
        0
    } else {
        2 + headers
            .iter()
            .take(256)
            .map(|(k, v)| 4 + k.len() + v.len())
            .sum::<usize>()
    };
    let mut f = begin_v2(FRAME_HEAD, RESP_ROOT_SIZE, meta_cap + 8);
    f[HEADER..HEADER + 2].copy_from_slice(&status.to_le_bytes());
    meta_out(
        &mut f,
        HEADER + 8,
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    );
    finish_aligned(f)
}

pub fn decode_head(f: &[u8]) -> io::Result<Response> {
    if frame_type(f) != Some(FRAME_HEAD) {
        return Err(bad("not a response head"));
    }
    let (root, size) = valid_v2(f, RESP_ROOT_SIZE)?;
    Ok(Response {
        status: u16::from_le_bytes([f[root], f[root + 1]]),
        headers: meta_in(read_var(f, size, root + 8)?)?,
        body: vec![],
    })
}

pub fn encode_data(chunk: &[u8]) -> Vec<u8> {
    let mut f = begin_v2(FRAME_DATA, CHUNK_ROOT_SIZE, chunk.len() + 8);
    put_var(&mut f, HEADER, chunk);
    finish_aligned(f)
}

pub fn data_chunk(f: &[u8]) -> io::Result<&[u8]> {
    if frame_type(f) != Some(FRAME_DATA) {
        return Err(bad("not a response data chunk"));
    }
    let (root, size) = valid_v2(f, CHUNK_ROOT_SIZE)?;
    read_var(f, size, root)
}

pub fn encode_end() -> Vec<u8> {
    finish_aligned(begin_v2(FRAME_END, CHUNK_ROOT_SIZE, 0))
}

/// Upgrade a duplex stream (`UnixStream` or `TcpStream`) to Binary WebSocket and
/// perform one unary/streamed `ZAP\0` v2 RPC roundtrip.
pub async fn ws_call_stream<S>(stream: S, host: &str, req: &Request) -> io::Result<Response>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (rh, mut wh) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(16 * 1024, rh);
    ws_client_handshake(&mut reader, &mut wh, host, "/v1/ws", *b"hanzo-zap-ws-v2!").await?;
    let frame = encode_request(req);
    let mut scratch = Vec::new();
    ws_write_client_bin(&mut wh, &frame, [0x5A, 0x41, 0x50, 0x02], &mut scratch).await?;
    let mut buf = Vec::new();
    let mut acc: Option<Response> = None;
    while ws_read_bin_into(&mut reader, &mut wh, true, &mut buf).await? {
        match frame_type(&buf) {
            Some(FRAME_RPC_RESP) => return decode_response(&buf),
            Some(FRAME_HEAD) => acc = Some(decode_head(&buf)?),
            Some(FRAME_DATA) => {
                let chunk = data_chunk(&buf)?;
                if let Some(ref mut r) = acc {
                    r.body.extend_from_slice(chunk);
                }
            }
            Some(FRAME_END) => {
                return acc.ok_or_else(|| bad("FRAME_END without FRAME_HEAD"));
            }
            _ => return Err(bad("unexpected ZAP frame kind")),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "ZAP WebSocket closed before response",
    ))
}

// ---- Router Envelopes (delegated to `hanzoai/zap` `::zap::rpc`) -------------

#[inline]
pub fn router_cap(f: &[u8]) -> io::Result<&[u8]> {
    if frame_type(f) != Some(FRAME_ROUTER) {
        return Err(bad("not a router envelope"));
    }
    let c = ::zap::rpc::parse_request_ref(f).map_err(|e| bad(&e.to_string()))?;
    Ok(c.cap)
}

#[inline]
pub fn router_request(method: u32, promise: u32, cap: &[u8], payload: &[u8]) -> Vec<u8> {
    ::zap::rpc::build_request_parts(method, promise, ::zap::rpc::NO_TARGET, cap, payload)
}

#[inline]
pub fn router_request_parts(f: &[u8]) -> io::Result<(u32, u32, &[u8], &[u8])> {
    if frame_type(f) != Some(FRAME_ROUTER) {
        return Err(bad("not a router envelope"));
    }
    let c = ::zap::rpc::parse_request_ref(f).map_err(|e| bad(&e.to_string()))?;
    Ok((c.method, c.promise_id, c.cap, c.payload))
}

#[inline]
pub fn router_response(status: u32, promise: u32, body: &[u8]) -> Vec<u8> {
    ::zap::rpc::build_response(status, promise, body)
}

#[inline]
pub fn router_response_parts(f: &[u8]) -> io::Result<(u32, u32, &[u8])> {
    if frame_type(f) != Some(FRAME_ROUTER) {
        return Err(bad("not a router envelope"));
    }
    let r = ::zap::rpc::parse_response_ref(f).map_err(|e| bad(&e.to_string()))?;
    Ok((r.status, r.promise_id, r.body))
}

#[inline]
pub fn router_refusal(status: u32) -> Vec<u8> {
    let f = ::zap::rpc::build_response(status, 0, &[]);
    let mut out = Vec::with_capacity(4 + f.len());
    out.extend_from_slice(&(f.len() as u32).to_le_bytes());
    out.extend_from_slice(&f);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_binary_zap_v2_request_and_response_contain_zero_http_strings() {
        let r = Request {
            method: "POST".into(),
            target: "/v1/dev/session".into(),
            headers: vec![
                ("Authorization".into(), "Bearer tok-123".into()),
                ("X-Org-Id".into(), "hanzo".into()),
            ],
            body: b"\x01\x02\x03\x04".to_vec(),
        };
        let f = encode_request(&r);
        assert_eq!(frame_type(&f), Some(FRAME_RPC_REQ));
        assert!(!f.windows(4).any(|w| w == b"HTTP"));
        assert_eq!(decode_request(&f).unwrap(), r);

        let r_extra = Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![
                ("Authorization".into(), "Bearer tok-456".into()),
                ("X-Hanzo-Guard".into(), "strict".into()),
            ],
            body: b"{}".to_vec(),
        };
        assert_eq!(decode_request(&encode_request(&r_extra)).unwrap(), r_extra);

        let resp = Response {
            status: 204,
            headers: vec![],
            body: vec![],
        };
        let rf = encode_response(&resp);
        assert_eq!(frame_type(&rf), Some(FRAME_RPC_RESP));
        assert!(!rf.windows(4).any(|w| w == b"HTTP"));
        assert_eq!(decode_response(&rf).unwrap(), resp);

        let resp_json = Response::json(200, &serde_json::json!({"ok": true}));
        assert_eq!(
            decode_response(&encode_response(&resp_json)).unwrap(),
            resp_json
        );

        let head = encode_head(
            200,
            &[
                ("Content-Type".into(), "text/event-stream".into()),
                ("Cache-Control".into(), "no-cache".into()),
            ],
        );
        let decoded_head = decode_head(&head).unwrap();
        assert_eq!(decoded_head.status, 200);
        assert_eq!(decoded_head.headers.len(), 2);
    }

    #[test]
    fn legacy_v1_or_truncated_or_forged_frame_is_refused() {
        let f = encode_request(&Request {
            method: "GET".into(),
            target: "/".into(),
            headers: vec![],
            body: vec![],
        });
        assert!(decode_request(&f[..20]).is_err());
        let mut bad_magic = f.clone();
        bad_magic[0] = b'X';
        assert!(decode_request(&bad_magic).is_err());
        let mut legacy_v1 = f.clone();
        legacy_v1[4..6].copy_from_slice(&1u16.to_le_bytes());
        assert!(decode_request(&legacy_v1).is_err());
        let mut legacy_kind = f.clone();
        legacy_kind[6..8].copy_from_slice(&(0x01u16 << 8).to_le_bytes());
        assert!(decode_request(&legacy_kind).is_err());
    }

    #[tokio::test]
    async fn binary_websocket_upgrade_and_zap_v2_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let (rh, mut wh) = tokio::io::split(server_io);
            let mut reader = BufReader::new(rh);
            ws_server_accept(&mut reader, &mut wh).await.unwrap();
            let mut buf = Vec::new();
            assert!(ws_read_bin_into(&mut reader, &mut wh, false, &mut buf)
                .await
                .unwrap());
            let (req_id, req) = decode_request_with_id(&buf).unwrap();
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/v1/hanzod");
            assert_eq!(req.bearer(), Some("jwt-xyz"));
            let resp = Response::json(200, &serde_json::json!({"ok": true}));
            ws_write_server_bin(&mut wh, &encode_response_for(req_id, &resp))
                .await
                .unwrap();
        });

        let req = Request {
            method: "POST".into(),
            target: "/v1/hanzod".into(),
            headers: vec![("Authorization".into(), "Bearer jwt-xyz".into())],
            body: b"{}".to_vec(),
        };
        let got = ws_call_stream(client_io, "localhost", &req).await.unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.body, br#"{"ok":true}"#);
        srv.await.unwrap();
    }
}

#[cfg(test)]
mod router_tests {
    use super::*;

    const FROM_TS: &str = "5a415000020000c8100000003b000000000000000700000000000000100000000a0000001200000005000000746f6b2e656e2e73696768656c6c6f";
    const REQ_FROM_GO: &str = "5a415000020000c810000000340000000100ffff090000000000000010000000060000000e00000002000000746f6b2e656e6869";
    const RESP_FROM_GO: &str =
        "5a415000020000c81000000029000000c800000009000000000000000800000005000000626f647921";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn envelopes_match_the_go_routers_bytes() {
        assert_eq!(
            router_request(0xFFFF0001, 9, b"tok.en", b"hi"),
            unhex(REQ_FROM_GO)
        );
        assert_eq!(router_response(200, 9, b"body!"), unhex(RESP_FROM_GO));
        assert_eq!(
            router_request_parts(&unhex(REQ_FROM_GO)).unwrap(),
            (0xFFFF0001, 9, &b"tok.en"[..], &b"hi"[..])
        );
        assert_eq!(
            router_response_parts(&unhex(RESP_FROM_GO)).unwrap(),
            (200, 9, &b"body!"[..])
        );
        assert_eq!(
            router_response_parts(&router_response(409, 1, b"")).unwrap(),
            (409, 1, &b""[..])
        );
    }

    #[test]
    fn the_cap_of_a_typescript_envelope_is_read() {
        let f = unhex(FROM_TS);
        assert_eq!(frame_type(&f), Some(FRAME_ROUTER));
        assert_eq!(router_cap(&f).unwrap(), b"tok.en.sig");
        assert!(router_cap(&f[..30]).is_err());
    }
}
