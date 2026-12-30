// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hook v1 over the unchanged authenticated ZAP1 hook envelope. Request
//! flags select the version (0 = legacy). Response flags carry status, so
//! response bodies start with the version byte, even on failure.
//!
//! Integers are little-endian, strings are u32-length UTF-8. The service
//! tag determines the canonical writer key. No body is sent for Position.

use super::{Call, HookOp, Position, ReplicationMode, Role};
use crate::ha::lease_coordinator::{
    CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY, MAX_POLICY_LEASE_TTL_MS,
};
use crate::ha::zap::{BinReader, BinWriter};
use std::io::{Error, ErrorKind, Result};

pub(crate) const VERSION: u16 = 1;

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid v1 hook body")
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
        || c.arch.as_ref().is_some_and(|s| !valid_text(s))
        || c.ttl_ms
            .is_some_and(|ms| !(1..=MAX_POLICY_LEASE_TTL_MS).contains(&ms))
        || c.deadline_unix_ms == Some(0)
        || (c.deadline_unix_ms.is_some() && c.ttl_ms.is_none())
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
        | u8::from(c.arch.is_some()) << 3);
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
    if let Some(arch) = &c.arch {
        w.str(arch);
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
        arch: (fields & 8 != 0).then(|| text(&mut r)).transpose()?,
    };
    if fields & !15 != 0 || r.u8().is_ok() {
        return Err(invalid());
    }
    validate(op, &call)?;
    Ok(call)
}

pub(crate) fn encode_position(p: &Position) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(48);
    w.u8(VERSION as u8);
    w.u8(match p.role {
        Role::Primary => 1,
        Role::Replica => 2,
    });
    let logical = p.replication_mode == ReplicationMode::Logical;
    w.u8(u8::from(p.ready)
        | u8::from(p.reseeded) << 1
        | u8::from(p.timeline.is_some()) << 2
        | u8::from(p.arch.is_some()) << 3
        | u8::from(logical) << 4
        | u8::from(p.logical_lag_bytes.is_some()) << 5);
    w.u64(p.position);
    w.u64(p.fenced_epoch);
    if let Some(t) = p.timeline {
        w.u64(t);
    }
    if let Some(arch) = &p.arch {
        w.str(arch);
    }
    if let Some(lag) = p.logical_lag_bytes {
        w.u64(lag);
    }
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
    let fields = r.u8()?;
    let p = crate::ha::promoter::Position {
        role: role.into(),
        ready: fields & 1 != 0,
        reseeded: Some(fields & 2 != 0),
        position: r.u64()?,
        fenced_epoch: r.u64()?,
        timeline: (fields & 4 != 0).then(|| r.u64()).transpose()?,
        arch: (fields & 8 != 0).then(|| text(&mut r)).transpose()?,
        replication_mode: Some(if fields & 16 != 0 {
            ReplicationMode::Logical
        } else {
            ReplicationMode::Physical
        }),
        logical_lag_bytes: (fields & 32 != 0).then(|| r.u64()).transpose()?,
    };
    if fields & !63 != 0 || r.u8().is_ok() {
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
            deadline_unix_ms: Some(65535),
            arch: None,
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
    fn position_conformance_and_strict_decoding() {
        let p = Position {
            role: Role::Replica,
            position: 2,
            fenced_epoch: 3,
            ready: true,
            reseeded: false,
            timeline: Some(9),
            arch: None,
            replication_mode: ReplicationMode::Physical,
            logical_lag_bytes: None,
        };
        let v = encode_position(&p);
        assert_eq!(
            v,
            [1, 2, 5, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]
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
            ("replica", 2, 3, true, Some(false), Some(9))
        );
        for end in 0..v.len() {
            assert!(decode_position(&v[..end]).is_err());
        }
        for (index, byte) in [(0, 2), (1, 3), (2, 8)] {
            let mut bad = v.clone();
            bad[index] = byte;
            assert!(decode_position(&bad).is_err());
        }
        assert!(decode_position(br#"{"role":"primary"}"#).is_err());
        assert!(decode_position(&[v.as_slice(), &[0]].concat()).is_err());
    }

    #[test]
    fn wire_round_trips_arch_and_logical_replication_fields() {
        let c = Call {
            service: "pg".into(),
            key: CANONICAL_PG_WRITER_KEY.into(),
            epoch: 77,
            holder: "dgx".into(),
            follow: Some("10.0.0.19:5432".into()),
            ttl_ms: None,
            deadline_unix_ms: None,
            arch: Some("arm64".into()),
        };
        let enc = encode_call(HookOp::Demote, &c).unwrap();
        assert_eq!(decode_call(HookOp::Demote, &enc).unwrap(), c);

        let p = Position {
            role: Role::Replica,
            position: 900_000,
            fenced_epoch: 12,
            ready: true,
            reseeded: true,
            timeline: Some(3),
            arch: Some("amd64".into()),
            replication_mode: ReplicationMode::Logical,
            logical_lag_bytes: Some(4096),
        };
        let enc_p = encode_position(&p);
        let dec_p = decode_position(&enc_p).unwrap();
        assert_eq!(dec_p.arch.as_deref(), Some("amd64"));
        assert_eq!(dec_p.replication_mode, Some(ReplicationMode::Logical));
        assert_eq!(dec_p.logical_lag_bytes, Some(4096));
    }
}
