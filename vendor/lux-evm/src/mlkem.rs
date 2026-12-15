// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The ML-KEM (FIPS 203) encapsulate precompile at `0x…012201` (`mlkemConfig`),
//! mirroring `luxfi/precompile/mlkem/contract.go` (LP-4318).
//!
//! Input layout:
//! - `[0]`      — operation byte (`0x01` = encapsulate)
//! - `[1]`      — mode byte (`0x00` = ML-KEM-512, `0x01` = ML-KEM-768, `0x02` = ML-KEM-1024)
//! - `[2..34]`  — 32-byte caller-supplied seed
//! - `[34..]`   — encapsulation key (800 / 1184 / 1568 bytes)
//!
//! Output layout: `ciphertext || shared_secret(32)`.
//!
//! Deterministic seed derivation: `SHA-256("MLKEM_ENCAP_v1" || caller || raw_seed)`
//! passed as the 32-byte FIPS 203 `Encaps_internal` coins `m`.

use ml_kem::{B32, EncapsulationKey, Key, MlKem1024, MlKem512, MlKem768};
use revm::precompile::PrecompileError;
use revm::primitives::{address, Address, Bytes};
use sha2::{Digest, Sha256};

use crate::precompile::Module;

/// `ContractAddress` (`0x…012201`, LP-4200 unified PQCrypto block).
pub const ADDRESS: Address = address!("0x0000000000000000000000000000000000012201");

/// The module's `ConfigKey`, and its name under `precompileUpgrades`.
pub const KEY: &str = "mlkemConfig";

/// The registration. `PrecompileProvider::run` invokes [`run_with_caller`] so
/// the real EVM caller binds into the derived seed; calling [`MODULE.run`]
/// directly uses `Address::ZERO`.
pub const MODULE: Module = Module {
    key: KEY,
    address: ADDRESS,
    gas,
    run,
};

const OP_ENCAPSULATE: u8 = 0x01;
const MODE_512: u8 = 0x00;
const MODE_768: u8 = 0x01;
const MODE_1024: u8 = 0x02;

const SEED_SIZE: usize = 32;

const MLKEM512_PK: usize = 800;
const MLKEM768_PK: usize = 1184;
const MLKEM1024_PK: usize = 1568;

const GAS_512: u64 = 50_000;
const GAS_768: u64 = 75_000;
const GAS_1024: u64 = 100_000;

/// `RequiredGas`: short inputs, unknown operations, and unknown modes charge
/// the ML-KEM-768 base cost (`75_000`), matching Go's `mlkemPrecompile.RequiredGas`.
pub fn gas(input: &[u8]) -> u64 {
    if input.len() < 2 || input[0] != OP_ENCAPSULATE {
        return GAS_768;
    }
    match input[1] {
        MODE_512 => GAS_512,
        MODE_768 => GAS_768,
        MODE_1024 => GAS_1024,
        _ => GAS_768,
    }
}

/// Execute with `Address::ZERO` as caller (stateless entry point).
pub fn run(input: &[u8]) -> Result<Bytes, PrecompileError> {
    run_with_caller(Address::ZERO, input)
}

/// Execute ML-KEM encapsulation with domain separation by `caller`.
pub fn run_with_caller(caller: Address, input: &[u8]) -> Result<Bytes, PrecompileError> {
    if input.len() < 2 {
        return Err(PrecompileError::other_static("invalid input"));
    }
    let op = input[0];
    let mode = input[1];
    if op != OP_ENCAPSULATE {
        return Err(PrecompileError::Other(
            format!("unsupported operation: 0x{op:02x}").into(),
        ));
    }
    encapsulate(caller, mode, &input[2..])
}

fn derive_seed(caller: Address, raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"MLKEM_ENCAP_v1");
    h.update(caller.as_slice());
    h.update(raw);
    h.finalize().into()
}

fn encapsulate(caller: Address, mode: u8, input: &[u8]) -> Result<Bytes, PrecompileError> {
    let pk_size = match mode {
        MODE_512 => MLKEM512_PK,
        MODE_768 => MLKEM768_PK,
        MODE_1024 => MLKEM1024_PK,
        _ => return Err(PrecompileError::other_static("unsupported ML-KEM mode")),
    };
    if input.len() != SEED_SIZE + pk_size {
        return Err(PrecompileError::other_static("invalid input"));
    }
    let seed = derive_seed(caller, &input[..SEED_SIZE]);
    let m: B32 = seed.into();
    let pk_bytes = &input[SEED_SIZE..];

    let mut out = Vec::new();
    match mode {
        MODE_512 => {
            let key: Key<EncapsulationKey<MlKem512>> = pk_bytes
                .try_into()
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let ek = EncapsulationKey::<MlKem512>::new(&key)
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            out.extend_from_slice(ct.as_slice());
            out.extend_from_slice(ss.as_slice());
        }
        MODE_768 => {
            let key: Key<EncapsulationKey<MlKem768>> = pk_bytes
                .try_into()
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let ek = EncapsulationKey::<MlKem768>::new(&key)
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            out.extend_from_slice(ct.as_slice());
            out.extend_from_slice(ss.as_slice());
        }
        MODE_1024 => {
            let key: Key<EncapsulationKey<MlKem1024>> = pk_bytes
                .try_into()
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let ek = EncapsulationKey::<MlKem1024>::new(&key)
                .map_err(|_| PrecompileError::other_static("invalid public key"))?;
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            out.extend_from_slice(ct.as_slice());
            out.extend_from_slice(ss.as_slice());
        }
        _ => unreachable!(),
    }
    Ok(Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::Kem;

    #[test]
    fn gas_matches_go_schedule() {
        assert_eq!(gas(&[]), 75_000);
        assert_eq!(gas(&[0x00; 32]), 75_000);
        assert_eq!(gas(&[OP_ENCAPSULATE, MODE_512]), 50_000);
        assert_eq!(gas(&[OP_ENCAPSULATE, MODE_768]), 75_000);
        assert_eq!(gas(&[OP_ENCAPSULATE, MODE_1024]), 100_000);
        assert_eq!(gas(&[OP_ENCAPSULATE, 0x99]), 75_000);
    }

    #[test]
    fn refuses_empty_and_unknown_op() {
        assert!(run(&[]).is_err());
        assert!(run(&[0u8; 32]).is_err());
    }

    #[test]
    fn encapsulate_roundtrip_all_modes() {
        use ml_kem::{Decapsulate, KeyExport};
        let seed_kp: ml_kem::Seed = [0x42u8; 64].into();
        let raw_seed = [0x11u8; 32];

        // 512
        let dk512 = <MlKem512 as Kem>::DecapsulationKey::from_seed(seed_kp);
        let ek512 = dk512.encapsulation_key().to_bytes();
        let mut inp = vec![OP_ENCAPSULATE, MODE_512];
        inp.extend_from_slice(&raw_seed);
        inp.extend_from_slice(ek512.as_slice());
        let out = run(&inp).expect("mlkem512 encap");
        assert_eq!(out.len(), 768 + 32);
        let ct: ml_kem::Ciphertext<MlKem512> = out[..768].try_into().unwrap();
        let ss = dk512.decapsulate(&ct);
        assert_eq!(ss.as_slice(), &out[768..]);

        // 768
        let dk768 = <MlKem768 as Kem>::DecapsulationKey::from_seed(seed_kp);
        let ek768 = dk768.encapsulation_key().to_bytes();
        let mut inp = vec![OP_ENCAPSULATE, MODE_768];
        inp.extend_from_slice(&raw_seed);
        inp.extend_from_slice(ek768.as_slice());
        let out = run(&inp).expect("mlkem768 encap");
        assert_eq!(out.len(), 1088 + 32);
        let ct: ml_kem::Ciphertext<MlKem768> = out[..1088].try_into().unwrap();
        let ss = dk768.decapsulate(&ct);
        assert_eq!(ss.as_slice(), &out[1088..]);

        // 1024
        let dk1024 = <MlKem1024 as Kem>::DecapsulationKey::from_seed(seed_kp);
        let ek1024 = dk1024.encapsulation_key().to_bytes();
        let mut inp = vec![OP_ENCAPSULATE, MODE_1024];
        inp.extend_from_slice(&raw_seed);
        inp.extend_from_slice(ek1024.as_slice());
        let out = run(&inp).expect("mlkem1024 encap");
        assert_eq!(out.len(), 1568 + 32);
        let ct: ml_kem::Ciphertext<MlKem1024> = out[..1568].try_into().unwrap();
        let ss = dk1024.decapsulate(&ct);
        assert_eq!(ss.as_slice(), &out[1568..]);
    }
}
