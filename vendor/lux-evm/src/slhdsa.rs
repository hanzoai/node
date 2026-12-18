// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The FIPS 205 SLH-DSA verify precompile at `0x…012203` (`slhdsaConfig`),
//! mirroring `luxfi/precompile/slhdsa/contract.go` (LP-3501 / LP-4200).
//!
//! Input layout (no selector, no ABI framing; exact length required):
//! - `[0]`                      — mode byte (`0x00..=0x05` SHA2, `0x10..=0x15` SHAKE)
//! - `[1..3]`                   — public key length as big-endian `uint16`
//! - `[3..3+pubKeyLen]`         — public key (32 / 48 / 64 bytes)
//! - `[pubKeyEnd..pubKeyEnd+2]` — message length as big-endian `uint16`
//! - `[msgStart..msgEnd]`       — message
//! - `[msgEnd..sigEnd]`         — signature (7856 / 17088 / 16224 / 35664 / 29792 / 49856 bytes)
//!
//! Output layout: one 32-byte word (`1` at byte `[31]` for valid, `0` for invalid).
//! Malformed frames (short, trailing bytes, unknown mode, mismatched `pubKeyLen`)
//! fail closed with a `PrecompileError` after deducting `gas(input)`.
//!
//! Verification is FIPS 205 pure `SLH-DSA.Verify` under domain-separation
//! context [`CONTEXT`] (`"lux-evm-precompile-slhdsa-v1"`). Signatures created
//! under any other context (including empty) are rejected.

use revm::precompile::PrecompileError;
use revm::primitives::{address, Address, Bytes};
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, VerifyingKey,
};

use crate::precompile::Module;

/// `ContractSLHDSAVerifyAddress` (`0x…012203`, LP-3501 / LP-4200 unified PQCrypto block).
pub const ADDRESS: Address = address!("0x0000000000000000000000000000000000012203");

/// The module's `ConfigKey`, and its name under `precompileUpgrades`.
pub const KEY: &str = "slhdsaConfig";

/// FIPS 205 domain-separation context for this precompile (`precompileCtx`).
pub const CONTEXT: &[u8] = b"lux-evm-precompile-slhdsa-v1";

/// The registration.
pub const MODULE: Module = Module {
    key: KEY,
    address: ADDRESS,
    gas,
    run,
};

// SLH-DSA modes: high nibble = hash family (0=SHA2, 1=SHAKE), low nibble = security/variant.
pub const MODE_SHA2_128S: u8 = 0x00;
pub const MODE_SHA2_128F: u8 = 0x01;
pub const MODE_SHA2_192S: u8 = 0x02;
pub const MODE_SHA2_192F: u8 = 0x03;
pub const MODE_SHA2_256S: u8 = 0x04;
pub const MODE_SHA2_256F: u8 = 0x05;

pub const MODE_SHAKE_128S: u8 = 0x10;
pub const MODE_SHAKE_128F: u8 = 0x11;
pub const MODE_SHAKE_192S: u8 = 0x12;
pub const MODE_SHAKE_192F: u8 = 0x13;
pub const MODE_SHAKE_256S: u8 = 0x14;
pub const MODE_SHAKE_256F: u8 = 0x15;

// Framing widths.
const MODE_LEN: usize = 1;
const PUBKEY_LEN_SIZE: usize = 2;
const MSG_LEN_SIZE: usize = 2;
const WORD_LEN: usize = 32;

// Public key sizes (2 * n).
pub const PK_128_SIZE: usize = 32;
pub const PK_192_SIZE: usize = 48;
pub const PK_256_SIZE: usize = 64;

// Signature sizes per FIPS 205 Table 2.
pub const SIG_128S_SIZE: usize = 7_856;
pub const SIG_128F_SIZE: usize = 17_088;
pub const SIG_192S_SIZE: usize = 16_224;
pub const SIG_192F_SIZE: usize = 35_664;
pub const SIG_256S_SIZE: usize = 29_792;
pub const SIG_256F_SIZE: usize = 49_856;

// Gas schedule matching `luxfi/precompile/slhdsa/contract.go`.
pub const GAS_128S_BASE: u64 = 50_000;
pub const GAS_128F_BASE: u64 = 75_000;
pub const GAS_192S_BASE: u64 = 100_000;
pub const GAS_192F_BASE: u64 = 150_000;
pub const GAS_256S_BASE: u64 = 175_000;
pub const GAS_256F_BASE: u64 = 250_000;
pub const GAS_PER_BYTE: u64 = 10;
pub const GAS_DEFAULT: u64 = 100_000;

/// What one FIPS 205 parameter set sizes, prices, and verifies.
#[derive(Clone, Copy)]
struct Params {
    public_key: usize,
    signature: usize,
    base_gas: u64,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
}

fn params(mode: u8) -> Option<Params> {
    Some(match mode {
        MODE_SHA2_128S => Params {
            public_key: PK_128_SIZE,
            signature: SIG_128S_SIZE,
            base_gas: GAS_128S_BASE,
            verify: verify::<Sha2_128s>,
        },
        MODE_SHA2_128F => Params {
            public_key: PK_128_SIZE,
            signature: SIG_128F_SIZE,
            base_gas: GAS_128F_BASE,
            verify: verify::<Sha2_128f>,
        },
        MODE_SHA2_192S => Params {
            public_key: PK_192_SIZE,
            signature: SIG_192S_SIZE,
            base_gas: GAS_192S_BASE,
            verify: verify::<Sha2_192s>,
        },
        MODE_SHA2_192F => Params {
            public_key: PK_192_SIZE,
            signature: SIG_192F_SIZE,
            base_gas: GAS_192F_BASE,
            verify: verify::<Sha2_192f>,
        },
        MODE_SHA2_256S => Params {
            public_key: PK_256_SIZE,
            signature: SIG_256S_SIZE,
            base_gas: GAS_256S_BASE,
            verify: verify::<Sha2_256s>,
        },
        MODE_SHA2_256F => Params {
            public_key: PK_256_SIZE,
            signature: SIG_256F_SIZE,
            base_gas: GAS_256F_BASE,
            verify: verify::<Sha2_256f>,
        },
        MODE_SHAKE_128S => Params {
            public_key: PK_128_SIZE,
            signature: SIG_128S_SIZE,
            base_gas: GAS_128S_BASE,
            verify: verify::<Shake128s>,
        },
        MODE_SHAKE_128F => Params {
            public_key: PK_128_SIZE,
            signature: SIG_128F_SIZE,
            base_gas: GAS_128F_BASE,
            verify: verify::<Shake128f>,
        },
        MODE_SHAKE_192S => Params {
            public_key: PK_192_SIZE,
            signature: SIG_192S_SIZE,
            base_gas: GAS_192S_BASE,
            verify: verify::<Shake192s>,
        },
        MODE_SHAKE_192F => Params {
            public_key: PK_192_SIZE,
            signature: SIG_192F_SIZE,
            base_gas: GAS_192F_BASE,
            verify: verify::<Shake192f>,
        },
        MODE_SHAKE_256S => Params {
            public_key: PK_256_SIZE,
            signature: SIG_256S_SIZE,
            base_gas: GAS_256S_BASE,
            verify: verify::<Shake256s>,
        },
        MODE_SHAKE_256F => Params {
            public_key: PK_256_SIZE,
            signature: SIG_256F_SIZE,
            base_gas: GAS_256F_BASE,
            verify: verify::<Shake256f>,
        },
        _ => return None,
    })
}

/// FIPS 205 `SLH-DSA.Verify` under an explicit `context`.
///
/// `#[inline(never)]` keeps each parameter set's large `Signature<P>` out of
/// the caller's stack frame so `run` does not reserve space for all 12 modes
/// simultaneously.
#[inline(never)]
pub fn verify_with_context<P: ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(vk) = VerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::<P>::try_from(signature) else {
        return false;
    };
    vk.try_verify_with_context(message, context, &sig).is_ok()
}

#[inline(never)]
fn verify<P: ParameterSet>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_with_context::<P>(public_key, message, CONTEXT, signature)
}

/// `RequiredGas`: base gas by mode plus `10` gas per declared message byte, or
/// [`GAS_DEFAULT`] (`100_000`) when input is empty or names an unsupported mode.
pub fn gas(input: &[u8]) -> u64 {
    let Some(&mode) = input.first() else {
        return GAS_DEFAULT;
    };
    let Some(p) = params(mode) else {
        return GAS_DEFAULT;
    };
    let header_size = MODE_LEN + PUBKEY_LEN_SIZE;
    if input.len() < header_size {
        return p.base_gas;
    }
    let pub_key_len = usize::from(u16::from_be_bytes([input[1], input[2]]));
    if pub_key_len != p.public_key {
        return p.base_gas;
    }
    let msg_len_offset = header_size + pub_key_len;
    if input.len() < msg_len_offset + MSG_LEN_SIZE {
        return p.base_gas;
    }
    let msg_len = u64::from(u16::from_be_bytes([
        input[msg_len_offset],
        input[msg_len_offset + 1],
    ]));
    p.base_gas + msg_len * GAS_PER_BYTE
}

/// `Run`, after `gas(input)` has been deducted.
pub fn run(input: &[u8]) -> Result<Bytes, PrecompileError> {
    let min_header = MODE_LEN + PUBKEY_LEN_SIZE;
    if input.len() < min_header {
        return Err(PrecompileError::other_static(
            "invalid input: need at least 3 bytes",
        ));
    }
    let mode = input[0];
    let Some(p) = params(mode) else {
        return Err(PrecompileError::other(format!(
            "unsupported SLH-DSA mode: 0x{mode:02x}"
        )));
    };
    let pub_key_len = usize::from(u16::from_be_bytes([input[1], input[2]]));
    if pub_key_len != p.public_key {
        return Err(PrecompileError::other(format!(
            "invalid input: expected pubkey size {} for mode 0x{mode:02x}, got {pub_key_len}",
            p.public_key
        )));
    }
    let pub_key_start = min_header;
    let pub_key_end = pub_key_start + pub_key_len;
    let msg_len_start = pub_key_end;
    let msg_len_end = msg_len_start + MSG_LEN_SIZE;
    if input.len() < msg_len_end {
        return Err(PrecompileError::other_static(
            "invalid input: input too short for message length",
        ));
    }
    let msg_len = usize::from(u16::from_be_bytes([
        input[msg_len_start],
        input[msg_len_start + 1],
    ]));
    let msg_start = msg_len_end;
    let msg_end = msg_start + msg_len;
    let sig_start = msg_end;
    let sig_end = sig_start + p.signature;
    if input.len() != sig_end {
        return Err(PrecompileError::other(format!(
            "invalid input: expected exactly {sig_end} bytes, got {}",
            input.len()
        )));
    }

    let ok = (p.verify)(
        &input[pub_key_start..pub_key_end],
        &input[msg_start..msg_end],
        &input[sig_start..sig_end],
    );
    Ok(word(ok))
}

/// Build a canonical calldata frame `[mode][pkLen:u16][pk][msgLen:u16][msg][sig]`.
pub fn encode_input(mode: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        MODE_LEN + PUBKEY_LEN_SIZE + public_key.len() + MSG_LEN_SIZE + message.len() + signature.len(),
    );
    out.push(mode);
    out.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    out.extend_from_slice(signature);
    out
}

/// Human-readable parameter set name matching Go's `slhdsa.ModeName`.
pub const fn mode_name(mode: u8) -> &'static str {
    match mode {
        MODE_SHA2_128S => "SLH-DSA-SHA2-128s",
        MODE_SHA2_128F => "SLH-DSA-SHA2-128f",
        MODE_SHA2_192S => "SLH-DSA-SHA2-192s",
        MODE_SHA2_192F => "SLH-DSA-SHA2-192f",
        MODE_SHA2_256S => "SLH-DSA-SHA2-256s",
        MODE_SHA2_256F => "SLH-DSA-SHA2-256f",
        MODE_SHAKE_128S => "SLH-DSA-SHAKE-128s",
        MODE_SHAKE_128F => "SLH-DSA-SHAKE-128f",
        MODE_SHAKE_192S => "SLH-DSA-SHAKE-192s",
        MODE_SHAKE_192F => "SLH-DSA-SHAKE-192f",
        MODE_SHAKE_256S => "SLH-DSA-SHAKE-256s",
        MODE_SHAKE_256F => "SLH-DSA-SHAKE-256f",
        _ => "unknown",
    }
}

fn word(ok: bool) -> Bytes {
    let mut out = [0u8; WORD_LEN];
    out[WORD_LEN - 1] = u8::from(ok);
    Bytes::copy_from_slice(&out)
}
