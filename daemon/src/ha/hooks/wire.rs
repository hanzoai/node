// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hook v2 over the unchanged authenticated ZAP1 hook envelope. Request
//! flags select the version (0 = legacy). Response flags carry status, so
//! response bodies start with the version byte, even on failure.
//!
//! Integers are little-endian, strings are u32-length UTF-8. The service
//! tag determines the canonical writer key. No body is sent for Position.

use super::{Call, HookOp, Position, Role};
use crate::ha::lease_coordinator::{
    CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY, MAX_POLICY_LEASE_TTL_MS,
};
use crate::ha::zap::{BinReader, BinWriter};
use std::io::{Error, ErrorKind, Result};

pub(crate) const VERSION: u16 = 2;

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid v2 hook body")
}

fn text(r: &mut BinReader<'_>) -> Result<String> {
    // BinReader::str is lossy; identities must round-trip byte-for-byte.
    String::from_utf8(r.opt_bytes()?.ok_or_else(invalid)?).map_err(|_| invalid())
}

fn valid_text(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn validate(op: HookOp, c: &Call) -> Result<u8> {
    let tag = match (c.service.as_str(), c.key.as_str()) {
        ("pg", CANONICAL_PG_WRITER_KEY) => 1,
        ("kv", CANONICAL_KV_MASTER_KEY) => 2,
        _ => return Err(invalid()),
    };
    if c.epoch == 0
        || !valid_text(&c.holder)
        || c.follow
            .as_ref()
            .is_some_and(|s| !valid_text(s) || op != HookOp::Demote)
        || c.ttl_ms
            .is_some_and(|ms| !(1..=MAX_POLICY_LEASE_TTL_MS).contains(&ms))
        || c.deadline_unix_ms == Some(0)
        || (c.deadline_unix_ms.is_some() && c.ttl_ms.is_none())
        || !c.unread.iter().all(|s| valid_text(s))
        || (!c.unread.is_empty() && op != HookOp::Promote)
        || (c.detach && op != HookOp::Demote)
        || op == HookOp::Position
        || (op == HookOp::Keepalive && c.ttl_ms.is_none())
        || (op == HookOp::Demote && c.ttl_ms.is_some())
    {
        return Err(invalid());
    }
    Ok(tag)
}

pub(crate) fn encode_call(op: HookOp, c: &Call) -> Result<Vec<u8>> {
    let tag = validate(op, c)?;
    let mut w = BinWriter::with_capacity(64);
    w.u8(tag);
    w.u8(u8::from(c.follow.is_some())
        | u8::from(c.ttl_ms.is_some()) << 1
        | u8::from(c.deadline_unix_ms.is_some()) << 2
        | u8::from(!c.unread.is_empty()) << 3
        | u8::from(c.detach) << 4);
    w.u64(c.epoch);
    w.str(&c.holder);
    if let Some(s) = &c.follow {
        w.str(s);
    }
    if let Some(ms) = c.ttl_ms {
        w.u64(ms);
    }
    if let Some(ms) = c.deadline_unix_ms {
        w.u64(ms);
    }
    if !c.unread.is_empty() {
        names(&mut w, &c.unread);
    }
    Ok(w.buf)
}

pub(crate) fn decode_call(op: HookOp, body: &[u8]) -> Result<Call> {
    let mut r = BinReader::new(body);
    let (service, key) = match r.u8()? {
        1 => ("pg", CANONICAL_PG_WRITER_KEY),
        2 => ("kv", CANONICAL_KV_MASTER_KEY),
        _ => return Err(invalid()),
    };
    let fields = r.u8()?;
    let call = Call {
        service: service.into(),
        key: key.into(),
        epoch: r.u64()?,
        holder: text(&mut r)?,
        follow: (fields & 1 != 0).then(|| text(&mut r)).transpose()?,
        ttl_ms: (fields & 2 != 0).then(|| r.u64()).transpose()?,
        deadline_unix_ms: (fields & 4 != 0).then(|| r.u64()).transpose()?,
        unread: if fields & 8 != 0 { listed(&mut r)? } else { Vec::new() },
        detach: fields & 16 != 0,
    };
    // An empty list is written as no list: one encoding per call.
    if fields & !31 != 0 || (fields & 8 != 0 && call.unread.is_empty()) || r.u8().is_ok() {
        return Err(invalid());
    }
    validate(op, &call)?;
    Ok(call)
}

fn names(w: &mut BinWriter, list: &[String]) {
    w.u64(list.len() as u64);
    for name in list {
        w.str(name);
    }
}

/// The count is the peer's word: nothing is reserved for it, and each name
/// must be there.
fn listed(r: &mut BinReader<'_>) -> Result<Vec<String>> {
    let count = r.u64()?;
    let mut list = Vec::new();
    for _ in 0..count {
        list.push(text(r)?);
    }
    Ok(list)
}

const READY: u16 = 1;
const RESEEDED: u16 = 1 << 1;
const TIMELINE: u16 = 1 << 2;
const POSITION: u16 = 1 << 3;
const LINK_KNOWN: u16 = 1 << 4;
const LINK_UP: u16 = 1 << 5;
const FLOOR: u16 = 1 << 6;
const SEALED: u16 = 1 << 7;
const DETACHED: u16 = 1 << 8;

/// `version role flags:u16 [position] fenced_epoch [timeline] replicas standbys`.
pub(crate) fn encode_position(p: &Position) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(44);
    w.u8(VERSION as u8);
    w.u8(match p.role {
        Role::Primary => 1,
        Role::Replica => 2,
    });
    let set = [
        (p.ready, READY),
        (p.reseeded, RESEEDED),
        (p.timeline.is_some(), TIMELINE),
        (p.position.is_some(), POSITION),
        (p.linked.is_some(), LINK_KNOWN),
        (p.linked == Some(true), LINK_UP),
        (p.floor, FLOOR),
        (p.sealed, SEALED),
        (p.detached, DETACHED),
    ];
    let flags = set.iter().filter(|(on, _)| *on).fold(0u16, |f, (_, bit)| f | bit);
    for byte in flags.to_le_bytes() {
        w.u8(byte);
    }
    if let Some(position) = p.position {
        w.u64(position);
    }
    w.u64(p.fenced_epoch);
    if let Some(t) = p.timeline {
        w.u64(t);
    }
    w.u64(p.replicas);
    names(&mut w, &p.standbys);
    w.buf
}

pub(crate) fn decode_position(body: &[u8]) -> Result<crate::ha::promoter::Position> {
    let mut r = BinReader::new(body);
    if r.u8()? != VERSION as u8 {
        return Err(invalid());
    }
    let role = match r.u8()? {
        1 => "primary",
        2 => "replica",
        _ => return Err(invalid()),
    };
    let flags = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let on = |bit: u16| flags & bit != 0;
    if flags >= DETACHED << 1 || (on(LINK_UP) && !on(LINK_KNOWN)) {
        return Err(invalid());
    }
    let p = crate::ha::promoter::Position {
        role: role.into(),
        ready: on(READY),
        reseeded: Some(on(RESEEDED)),
        position: on(POSITION).then(|| r.u64()).transpose()?,
        fenced_epoch: r.u64()?,
        timeline: on(TIMELINE).then(|| r.u64()).transpose()?,
        linked: on(LINK_KNOWN).then_some(on(LINK_UP)),
        floor: on(FLOOR),
        sealed: on(SEALED),
        detached: on(DETACHED),
        replicas: r.u64()?,
        standbys: listed(&mut r)?,
    };
    if r.u8().is_ok() {
        return Err(invalid());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_call_conformance_and_strict_decoding() {
        let mut c = Call {
            service: "pg".into(),
            key: CANONICAL_PG_WRITER_KEY.into(),
            epoch: 42,
            holder: "a".into(),
            follow: None,
            ttl_ms: Some(5000),
            unread: Vec::new(),
            detach: false,
            deadline_unix_ms: Some(65535),
        };
        let v = encode_call(HookOp::Keepalive, &c).unwrap();
        assert_eq!(
            v,
            [
                1, 6, 42, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'a', 136, 19, 0, 0, 0, 0, 0, 0, 255,
                255, 0, 0, 0, 0, 0, 0
            ]
        );
        assert_eq!(decode_call(HookOp::Keepalive, &v).unwrap(), c);
        for end in 0..v.len() {
            assert!(decode_call(HookOp::Keepalive, &v[..end]).is_err());
        }
        assert!(decode_call(HookOp::Demote, &v).is_err());
        assert!(decode_call(HookOp::Keepalive, &[v.as_slice(), &[0]].concat()).is_err());
        for (index, byte) in [(0, 3), (1, 0x86), (2, 0), (10, 255), (14, 255)] {
            let mut bad = v.clone();
            bad[index] = byte;
            assert!(decode_call(HookOp::Keepalive, &bad).is_err());
        }
        c.service = "kv".into();
        assert!(encode_call(HookOp::Keepalive, &c).is_err());
        c.key = CANONICAL_KV_MASTER_KEY.into();
        c.deadline_unix_ms = None;
        c.ttl_ms = None;
        c.follow = Some("127.0.0.1:6380".into());
        assert_eq!(
            decode_call(HookOp::Demote, &encode_call(HookOp::Demote, &c).unwrap()).unwrap(),
            c
        );
        assert!(encode_call(HookOp::Promote, &c).is_err());
    }

    #[test]
    fn whom_a_promotion_did_not_read_and_a_detach_cross_the_wire() {
        let mut c = Call {
            service: "pg".into(),
            key: CANONICAL_PG_WRITER_KEY.into(),
            epoch: 9,
            holder: "a".into(),
            follow: None,
            ttl_ms: Some(5000),
            unread: vec!["b".into(), "c".into()],
            detach: false,
            deadline_unix_ms: None,
        };
        let v = encode_call(HookOp::Promote, &c).unwrap();
        assert_eq!(decode_call(HookOp::Promote, &v).unwrap(), c);
        for end in 0..v.len() {
            assert!(decode_call(HookOp::Promote, &v[..end]).is_err());
        }
        assert!(encode_call(HookOp::Keepalive, &c).is_err());
        assert!(encode_call(HookOp::Demote, &c).is_err());
        c.unread = Vec::new();
        c.ttl_ms = None;
        c.detach = true;
        let v = encode_call(HookOp::Demote, &c).unwrap();
        assert_eq!(decode_call(HookOp::Demote, &v).unwrap(), c);
        assert!(encode_call(HookOp::Promote, &c).is_err());
    }

    #[test]
    fn position_conformance_and_strict_decoding() {
        let mut p = Position {
            role: Role::Replica,
            position: Some(2),
            fenced_epoch: 3,
            ready: true,
            reseeded: false,
            timeline: Some(9),
            linked: None,
            floor: false,
            sealed: false,
            detached: false,
            standbys: Vec::new(),
            replicas: 0,
        };
        let v = encode_position(&p);
        assert_eq!(
            v,
            [
                2, 2, 13, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        let got = decode_position(&v).unwrap();
        assert_eq!(
            (
                got.role.as_str(),
                got.position,
                got.fenced_epoch,
                got.ready,
                got.reseeded,
                got.timeline
            ),
            ("replica", Some(2), 3, true, Some(false), Some(9))
        );
        for end in 0..v.len() {
            assert!(decode_position(&v[..end]).is_err());
        }
        // An old version, an unknown role, a link up that is not known, an unknown flag.
        for (index, byte) in [(0, 1), (1, 3), (2, 0x20), (3, 2)] {
            let mut bad = v.clone();
            bad[index] = byte;
            assert!(decode_position(&bad).is_err());
        }
        assert!(decode_position(br#"{"role":"primary"}"#).is_err());
        assert!(decode_position(&[v.as_slice(), &[0]].concat()).is_err());

        // Every field an election reads survives, and an unread position stays unread.
        p.position = None;
        p.linked = Some(false);
        p.floor = true;
        p.sealed = true;
        p.detached = true;
        p.standbys = vec!["a".into(), "b".into()];
        p.replicas = 2;
        let got = decode_position(&encode_position(&p)).unwrap();
        assert_eq!(
            (got.position, got.linked, got.floor, got.sealed, got.detached, got.standbys, got.replicas),
            (None, Some(false), true, true, true, p.standbys.clone(), 2)
        );
        p.linked = Some(true);
        assert_eq!(decode_position(&encode_position(&p)).unwrap().linked, Some(true));
    }
}
