// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The ML-DSA verify precompile at 0x…012202 (`mldsaConfig`), as
//! `luxfi/precompile@v0.19.33 mldsa/contract.go` has it.
//!
//! The input has no selector and no ABI framing: a mode byte, the public key,
//! the message length as a uint256, the signature, then the message, and its
//! length must be exact. The answer is one 32-byte word, 1 for a signature
//! that verifies and 0 for one that does not; an input that is not a frame the
//! mode names is an error, not a 0.
//!
//! Three modes (`0x44`, `0x65`, `0x87`) and one batch operation (`0x10`) are
//! served, because Go serves them: a chain's contracts may call any of them.
//!
//! Verification is FIPS 204 pure ML-DSA (Algorithm 3, not HashML-DSA) under the
//! context [`CONTEXT`]. A signature made under another context, the empty one
//! included, does not verify: it is the context that keeps a signature made for
//! some other protocol from being replayed here. Everything the verifier reads
//! is public, so nothing in it needs to run in constant time.
//!
//! ENGINE. RustCrypto's `ml-dsa`, the crate Proof-of-AI already verifies
//! attestations with. It implements FIPS 204 with an explicit context string,
//! and its verdicts are pinned here against the vectors Go's circl produced.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, VerifyingKey,
};
use revm::precompile::PrecompileError;
use revm::primitives::{address, Address, Bytes};

use crate::precompile::Module;

/// `ContractMLDSAVerifyAddress`.
pub const ADDRESS: Address = address!("0x0000000000000000000000000000000000012202");

/// The module's `ConfigKey`, and its name under `precompileUpgrades`.
pub const KEY: &str = "mldsaConfig";

/// FIPS 204 §5.3 domain separation for this precompile (`precompileCtx`).
pub const CONTEXT: &[u8] = b"lux-evm-precompile-mldsa-v1";

/// The registration.
pub const MODULE: Module = Module {
    key: KEY,
    address: ADDRESS,
    gas,
    run,
};

const MODE_44: u8 = 0x44;
const MODE_65: u8 = 0x65;
const MODE_87: u8 = 0x87;
const OP_BATCH: u8 = 0x10;

/// The mode byte, and the width of a message length and of a batch count.
const MODE: usize = 1;
const LEN: usize = 32;
const COUNT: usize = 2;

const PER_BYTE: u64 = 10;
const BATCH_BASE: u64 = 50_000;
const BATCH_PER_SIG: u64 = 40_000;
/// What an input too short or too strange to name its mode is charged: the
/// ML-DSA-65 base price.
const DEFAULT: u64 = 100_000;

/// What one parameter set sizes and charges.
#[derive(Clone, Copy)]
struct Params {
    public_key: usize,
    signature: usize,
    base: u64,
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
}

/// `getModeParams`.
fn params(mode: u8) -> Option<Params> {
    Some(match mode {
        MODE_44 => Params {
            public_key: 1312,
            signature: 2420,
            base: 75_000,
            verify: verify::<MlDsa44>,
        },
        MODE_65 => Params {
            public_key: 1952,
            signature: 3309,
            base: 100_000,
            verify: verify::<MlDsa65>,
        },
        MODE_87 => Params {
            public_key: 2592,
            signature: 4627,
            base: 150_000,
            verify: verify::<MlDsa87>,
        },
        _ => return None,
    })
}

/// FIPS 204 `ML-DSA.Verify` under [`CONTEXT`]. A key or signature that does not
/// decode does not verify.
fn verify<P: ml_dsa::MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<P>::decode(&pk).verify_with_context(message, CONTEXT, &sig)
}

/// `readUint256`: a big-endian uint256 as a u64, SATURATING when it does not
/// fit. Truncating would let one length be spelled many ways, and two calldatas
/// would then verify the same signature.
fn uint256(word: &[u8]) -> u64 {
    let (high, low) = word.split_at(24);
    if high.iter().any(|&b| b != 0) {
        return u64::MAX;
    }
    u64::from_be_bytes(low.try_into().expect("a word is thirty-two bytes"))
}

/// `RequiredGas`: the price, read off the input alone.
///
/// A base by mode, ten gas a message byte, and the ML-DSA-65 base for an input
/// that does not name a mode. A declared length so large the price would
/// overflow is priced at the maximum, which no call can pay.
pub fn gas(input: &[u8]) -> u64 {
    let Some(&first) = input.first() else {
        return DEFAULT;
    };
    if first == OP_BATCH {
        if input.len() < MODE + MODE + COUNT {
            return BATCH_BASE;
        }
        let count = u64::from(u16::from_be_bytes([input[2], input[3]]));
        return BATCH_BASE + count * BATCH_PER_SIG;
    }
    let Some(p) = params(first) else {
        return DEFAULT;
    };
    let at = MODE + p.public_key;
    if input.len() < at + LEN {
        return p.base;
    }
    let len = uint256(&input[at..at + LEN]);
    if len > (u64::MAX - p.base) / PER_BYTE {
        return u64::MAX;
    }
    p.base + len * PER_BYTE
}

/// `Run`, after the price is paid.
pub fn run(input: &[u8]) -> Result<Bytes, PrecompileError> {
    let Some(&first) = input.first() else {
        return Err(refuse("need at least mode byte"));
    };
    if first == OP_BATCH {
        return batch(input);
    }
    let Some(p) = params(first) else {
        return Err(PrecompileError::other(format!(
            "unsupported ML-DSA mode: 0x{first:02x}"
        )));
    };
    let key_end = MODE + p.public_key;
    let sig_start = key_end + LEN;
    let sig_end = sig_start + p.signature;
    if input.len() < sig_end {
        return Err(refuse("input shorter than the frame"));
    }
    let len = uint256(&input[key_end..sig_start]);
    if len != (input.len() - sig_end) as u64 {
        return Err(refuse("input length is not the frame plus its message"));
    }
    let ok = (p.verify)(
        &input[MODE..key_end],
        &input[sig_end..],
        &input[sig_start..sig_end],
    );
    Ok(word(ok))
}

/// A verdict as the word the call returns.
fn word(ok: bool) -> Bytes {
    let mut out = [0u8; LEN];
    out[LEN - 1] = u8::from(ok);
    Bytes::copy_from_slice(&out)
}

fn refuse(why: &'static str) -> PrecompileError {
    PrecompileError::other_static(why)
}

/// `runBatchVerify`: `0x10 || mode || count(u16) || count * (publicKey ||
/// messageLen || signature || message)`. All of it or none: a frame that is
/// short anywhere, or longer than its entries, is an error. The answer is one
/// byte per entry, right-aligned in a whole number of words.
fn batch(input: &[u8]) -> Result<Bytes, PrecompileError> {
    if input.len() < MODE + MODE + COUNT {
        return Err(refuse("batch header too short"));
    }
    // An empty batch is checked like any other: its mode is named and its frame
    // ends where it says.
    let Some(p) = params(input[1]) else {
        return Err(PrecompileError::other(format!(
            "unsupported ML-DSA mode: 0x{:02x}",
            input[1]
        )));
    };
    let count = usize::from(u16::from_be_bytes([input[2], input[3]]));
    let mut at = MODE + MODE + COUNT;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let key = take(input, &mut at, p.public_key)?;
        let len = uint256(take(input, &mut at, LEN)?);
        let sig = take(input, &mut at, p.signature)?;
        // The length stays a u64 to the bounds check: narrowed first, a length
        // at or above 2^63 would read as negative and pass it.
        if len > (input.len() - at) as u64 {
            return Err(refuse("batch entry truncated at message"));
        }
        let msg = take(input, &mut at, len as usize)?;
        entries.push((key, msg, sig));
    }
    if at != input.len() {
        return Err(refuse("batch has trailing bytes"));
    }
    let words = count.div_ceil(LEN).max(1) * LEN;
    let mut out = vec![0u8; words];
    for (i, (key, msg, sig)) in entries.into_iter().enumerate() {
        out[words - count + i] = u8::from((p.verify)(key, msg, sig));
    }
    Ok(Bytes::from(out))
}

/// The next `n` bytes of `input` from `at`, or the error a frame that ends
/// early is.
fn take<'a>(input: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], PrecompileError> {
    let end = at
        .checked_add(n)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| refuse("batch entry truncated"))?;
    let out = &input[*at..end];
    *at = end;
    Ok(out)
}
