// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The X-Wing hybrid KEM (X25519 + ML-KEM-768) precompile at `0x…2221`
//! (`xwingConfig`), mirroring `luxfi/precompile/xwing/contract.go` (LP-2221)
//! and `draft-connolly-cfrg-xwing-kem-05`.
//!
//! Input layout:
//! - `[0]`          — operation byte (`0x02` = encapsulate)
//! - `[1..33]`      — 32-byte caller-supplied seed
//! - `[33..1249]`   — 1216-byte X-Wing public key (`pk_M(1184) || pk_X(32)`)
//!
//! Output layout: `[ct_len(2, BE=1120)][ct_M(1088)][ct_X(32)][ss(32)]` (1154 bytes).

use ml_kem::{B32, EncapsulationKey, Key, MlKem768};
use revm::precompile::PrecompileError;
use revm::primitives::{address, Address, Bytes};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

use crate::precompile::Module;

/// `ContractAddress` (`0x…2221`, LP-2221 PQ hybrid KEM).
pub const ADDRESS: Address = address!("0x0000000000000000000000000000000000002221");

/// The module's `ConfigKey`, and its name under `precompileUpgrades`.
pub const KEY: &str = "xwingConfig";

/// The registration. `PrecompileProvider::run` invokes [`run_with_caller`] so
/// the real EVM caller binds into the derived seed; calling [`MODULE.run`]
/// directly uses `Address::ZERO`.
pub const MODULE: Module = Module {
    key: KEY,
    address: ADDRESS,
    gas,
    run,
};

const OP_ENCAPSULATE: u8 = 0x02;
const SEED_SIZE: usize = 32;
const MLKEM768_PK_SIZE: usize = 1184;
const X25519_PK_SIZE: usize = 32;
const PK_SIZE: usize = MLKEM768_PK_SIZE + X25519_PK_SIZE; // 1216
const CT_SIZE: usize = 1088 + 32; // 1120

const GAS_ENCAPSULATE: u64 = 40_000;
const GAS_REFUSE: u64 = 1_000;

/// X-Wing combiner domain label (`\.//^\`).
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

/// `RequiredGas`: `0x02` costs `40_000`, everything else (including empty input)
/// costs `GasRefuse` (`1_000`).
pub fn gas(input: &[u8]) -> u64 {
    if input.first() == Some(&OP_ENCAPSULATE) {
        GAS_ENCAPSULATE
    } else {
        GAS_REFUSE
    }
}

/// Execute with `Address::ZERO` as caller (stateless entry point).
pub fn run(input: &[u8]) -> Result<Bytes, PrecompileError> {
    run_with_caller(Address::ZERO, input)
}

/// Execute X-Wing encapsulation with domain separation by `caller`.
pub fn run_with_caller(caller: Address, input: &[u8]) -> Result<Bytes, PrecompileError> {
    if input.is_empty() {
        return Err(PrecompileError::other_static("invalid input"));
    }
    if input[0] != OP_ENCAPSULATE {
        return Err(PrecompileError::other_static("invalid xwing operation"));
    }
    if input.len() != 1 + SEED_SIZE + PK_SIZE {
        return Err(PrecompileError::other_static("invalid input"));
    }

    let raw_seed = &input[1..1 + SEED_SIZE];
    let pk_bytes = &input[1 + SEED_SIZE..];
    let pk_m_bytes = &pk_bytes[..MLKEM768_PK_SIZE];
    let pk_x: [u8; 32] = pk_bytes[MLKEM768_PK_SIZE..]
        .try_into()
        .expect("32-byte x25519 pk");

    let key_m: Key<EncapsulationKey<MlKem768>> = pk_m_bytes
        .try_into()
        .map_err(|_| PrecompileError::other_static("invalid public key"))?;
    let ek_m = EncapsulationKey::<MlKem768>::new(&key_m)
        .map_err(|_| PrecompileError::other_static("invalid public key"))?;

    let (seed_m, ek_x) = expand_seed(caller, raw_seed);
    let m: B32 = seed_m.into();
    let (ct_m, ss_m) = ek_m.encapsulate_deterministic(&m);

    // RFC 7748 X25519 (matching circl/dh/x25519 KeyGen + Shared).
    let ct_x = x25519(ek_x, X25519_BASEPOINT_BYTES);
    let ss_x = x25519(ek_x, pk_x);

    // X-Wing combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\").
    let mut h = Sha3_256::new();
    h.update(ss_m.as_slice());
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(XWING_LABEL);
    let ss: [u8; 32] = h.finalize().into();

    let mut out = Vec::with_capacity(2 + CT_SIZE + 32);
    out.extend_from_slice(&(CT_SIZE as u16).to_be_bytes());
    out.extend_from_slice(ct_m.as_slice());
    out.extend_from_slice(&ct_x);
    out.extend_from_slice(&ss);
    Ok(Bytes::from(out))
}

fn expand_seed(caller: Address, raw: &[u8]) -> ([u8; 32], [u8; 32]) {
    let part = |tag: u8| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"XWING_ENCAP_v1");
        h.update(caller.as_slice());
        h.update(raw);
        h.update([tag]);
        h.finalize().into()
    };
    (part(0x00), part(0x01))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Kem, KeyExport};

    #[test]
    fn gas_matches_go_schedule() {
        assert_eq!(gas(&[]), 1_000);
        assert_eq!(gas(&[0x00; 32]), 1_000);
        assert_eq!(gas(&[0x01]), 1_000);
        assert_eq!(gas(&[OP_ENCAPSULATE]), 40_000);
    }

    #[test]
    fn refuses_empty_and_bad_op() {
        assert!(run(&[]).is_err());
        assert!(run(&[0u8; 32]).is_err());
        assert!(run(&[OP_ENCAPSULATE, 0u8]).is_err());
    }

    #[test]
    fn encapsulate_produces_framed_ciphertext_and_shared_secret() {
        let dk_m = <MlKem768 as Kem>::DecapsulationKey::from_seed([0x24u8; 64].into());
        let pk_m = dk_m.encapsulation_key().to_bytes();
        let sk_x = [0x33u8; 32];
        let pk_x = x25519(sk_x, X25519_BASEPOINT_BYTES);

        let mut inp = vec![OP_ENCAPSULATE];
        inp.extend_from_slice(&[0x77u8; 32]);
        inp.extend_from_slice(pk_m.as_slice());
        inp.extend_from_slice(&pk_x);

        let out = run(&inp).expect("xwing encap");
        assert_eq!(out.len(), 2 + CT_SIZE + 32);
        assert_eq!(u16::from_be_bytes([out[0], out[1]]) as usize, CT_SIZE);
    }
}
