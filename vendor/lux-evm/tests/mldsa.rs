// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The ML-DSA verify precompile (0x…012202) against what Go computes.
//!
//! Three sources, none of them ours alone:
//!
//! - `mldsa_drift.json`, `luxfi/precompile@v0.19.33 mldsa/testdata`: the key and
//!   the deterministic signature circl derives from the NIST seed, pinned by
//!   their first 32 bytes, for all three parameter sets. Reproducing those bytes
//!   here, then verifying the signature through the precompile, is a
//!   byte-for-byte agreement between two implementations.
//! - `mldsa65_guardian_selftest.json`, `luxfi/standard@v1.16.5
//!   test/vectors`: the signature the Guardian's `selfTest()` carries.
//! - The refusals Go's `Run` makes, one frame at a time.

use lux_evm::mldsa::{gas, run, ADDRESS, CONTEXT};
use lux_evm::precompile::{Precompiles, LATTICE};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};
use revm::primitives::hardfork::SpecId;
use serde_json::Value;
use sha3::{Digest, Keccak256};

const KAT: &str = include_str!("vectors/mldsa_drift.json");
const GUARDIAN: &str = include_str!("vectors/mldsa65_guardian_selftest.json");
const MESSAGE: &[u8] = b"lux-precompile-nist-kat-v1";

fn unhex(v: &Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().expect("a string")).expect("hex")
}

/// `mode || publicKey || uint256(len) || signature || message`.
fn frame(mode: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut f = vec![mode];
    f.extend_from_slice(pk);
    f.extend_from_slice(&[0u8; 24]);
    f.extend_from_slice(&(msg.len() as u64).to_be_bytes());
    f.extend_from_slice(sig);
    f.extend_from_slice(msg);
    f
}

/// The key and signature the NIST seed gives under `ctx`, as bytes.
fn sign<P: MlDsaParams>(seed: &[u8], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = SigningKey::<P>::from_seed(&seed.try_into().expect("32 bytes"));
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .expect("signs");
    (sk.verifying_key().encode().to_vec(), sig.encode().to_vec())
}

fn sign_mode(mode: u8, seed: &[u8], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match mode {
        0x44 => sign::<MlDsa44>(seed, msg, ctx),
        0x65 => sign::<MlDsa65>(seed, msg, ctx),
        0x87 => sign::<MlDsa87>(seed, msg, ctx),
        _ => unreachable!(),
    }
}

fn mode_byte(v: &Value) -> u8 {
    u8::from_str_radix(
        v["mode_byte"].as_str().unwrap().trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

fn verdict(input: &[u8]) -> u8 {
    let out = run(input).expect("a well-formed frame answers");
    assert_eq!(out.len(), 32);
    assert!(out[..31].iter().all(|&b| b == 0));
    out[31]
}

/// The ML-DSA-65 frame the Guardian vector makes.
fn guardian() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let v: Value = serde_json::from_str(GUARDIAN).unwrap();
    (
        unhex(&v["publicKey"]),
        unhex(&v["message"]),
        unhex(&v["signature"]),
    )
}

#[test]
fn circl_and_ml_dsa_derive_the_same_bytes_and_the_precompile_accepts_them() {
    let f: Value = serde_json::from_str(KAT).unwrap();
    let vectors = f["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    for v in vectors {
        let mode = mode_byte(v);
        let seed = alloy_primitives::hex::decode(v["seed_hex"].as_str().unwrap()).unwrap();
        let (pk, sig) = sign_mode(mode, &seed, MESSAGE, CONTEXT);
        assert_eq!(pk.len(), v["public_key_size"].as_u64().unwrap() as usize);
        assert_eq!(sig.len(), v["signature_size"].as_u64().unwrap() as usize);
        assert_eq!(
            pk[..32],
            unhex(&v["expected_public_key_prefix_hex"])[..],
            "{v}"
        );
        assert_eq!(
            sig[..32],
            unhex(&v["expected_signature_prefix_hex"])[..],
            "{v}"
        );

        let input = frame(mode, &pk, MESSAGE, &sig);
        assert_eq!(verdict(&input), 1, "mode 0x{mode:02x} verifies");

        // The same frame with one signature byte flipped is a 0, not an error.
        let mut bad = input.clone();
        let at = 1 + pk.len() + 32 + 7;
        bad[at] ^= 1;
        assert_eq!(verdict(&bad), 0, "mode 0x{mode:02x} tampered signature");

        // Another message, the right length.
        let mut other = input.clone();
        *other.last_mut().unwrap() ^= 1;
        assert_eq!(verdict(&other), 0, "mode 0x{mode:02x} tampered message");

        // A signature made under the empty context, or another one, is refused.
        for ctx in [
            &b""[..],
            b"lux-evm-precompile-mldsa-v2",
            b"lux-evm-precompile-mldsa-v",
        ] {
            let (_, wrong) = sign_mode(mode, &seed, MESSAGE, ctx);
            assert_eq!(
                verdict(&frame(mode, &pk, MESSAGE, &wrong)),
                0,
                "mode 0x{mode:02x} under context {ctx:?}"
            );
        }
    }
}

#[test]
fn the_guardian_self_test_verifies_and_one_flipped_byte_does_not() {
    let (pk, msg, sig) = guardian();
    assert_eq!((pk.len(), msg.len(), sig.len()), (1952, 32, 3309));
    // The message is what the vector says it is.
    assert_eq!(msg, Keccak256::digest(b"lux.guardian.selftest.v1").to_vec());
    let good = frame(0x65, &pk, &msg, &sig);
    assert_eq!(verdict(&good), 1);

    for at in [1, 1 + 1952 + 32, good.len() - 33, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(verdict(&bad), 0, "byte {at} flipped");
    }
}

#[test]
fn the_guardian_signature_is_bound_to_the_precompile_context() {
    // Verified under the empty context it must fail: the context is in the
    // signed bytes, which is what keeps a Warp or UTXO signature out.
    let (pk, msg, sig) = guardian();
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
    let pk = VerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..]).unwrap(),
    );
    let sig =
        Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(&sig[..]).unwrap())
            .unwrap();
    assert!(pk.verify_with_context(&msg, CONTEXT, &sig));
    assert!(!pk.verify_with_context(&msg, &[], &sig));
}

#[test]
fn a_frame_that_is_not_exact_fails() {
    let (pk, msg, sig) = guardian();
    let good = frame(0x65, &pk, &msg, &sig);
    assert!(run(&[]).is_err(), "empty");
    // Truncated: at every boundary and one short of the end.
    for cut in [
        1,
        1 + 1952,
        1 + 1952 + 31,
        1 + 1952 + 32,
        good.len() - 33,
        good.len() - 1,
    ] {
        assert!(run(&good[..cut]).is_err(), "cut to {cut}");
    }
    // Over-long.
    let mut long = good.clone();
    long.push(0);
    assert!(run(&long).is_err(), "one byte over");
    long.extend_from_slice(&[0u8; 4096]);
    assert!(run(&long).is_err(), "many bytes over");
    // A length that disagrees with the message in either direction.
    for len in [31u8, 33] {
        let mut f = good.clone();
        f[1 + 1952 + 31] = len;
        assert!(run(&f).is_err(), "length {len}");
    }
    // A length that does not fit in 64 bits is refused, not truncated: the low
    // eight bytes still say 32.
    let mut f = good.clone();
    f[1 + 1952] = 0xff;
    assert!(run(&f).is_err(), "a length spelled in the high bytes");
    assert_eq!(gas(&f), u64::MAX, "and priced beyond any limit");
}

#[test]
fn a_mode_that_is_not_served_fails() {
    let (pk, msg, sig) = guardian();
    let good = frame(0x65, &pk, &msg, &sig);
    for mode in [
        0x00u8, 0x01, 0x0f, 0x11, 0x43, 0x45, 0x64, 0x66, 0x86, 0x88, 0xff,
    ] {
        let mut f = good.clone();
        f[0] = mode;
        assert!(run(&f).is_err(), "mode 0x{mode:02x}");
    }
    // A served mode over a frame of another mode's size.
    for mode in [0x44u8, 0x87] {
        let mut f = good.clone();
        f[0] = mode;
        assert!(run(&f).is_err(), "mode 0x{mode:02x} over a 65 frame");
    }
}

#[test]
fn the_price_is_a_base_by_mode_and_ten_a_message_byte() {
    let (pk, msg, sig) = guardian();
    let good = frame(0x65, &pk, &msg, &sig);
    // 100,000 + 10 * 32: the 100,320 the Guardian's verify budget is written
    // against.
    assert_eq!(gas(&good), 100_320);

    let mut f = good.clone();
    f.truncate(1 + 1952 + 32);
    assert_eq!(gas(&f), 100_320, "the length word is all the price reads");
    f.truncate(1 + 1952 + 31);
    assert_eq!(gas(&f), 100_000, "one byte short of a length word");
    assert_eq!(gas(&[]), 100_000);
    assert_eq!(gas(&[0x65]), 100_000);
    assert_eq!(gas(&[0x66; 9000]), 100_000, "an unknown mode");
    assert_eq!(gas(&[0x44]), 75_000);
    assert_eq!(gas(&[0x87]), 150_000);

    // Priced from the declared length, not the real one.
    for (mode, pk_len, base) in [
        (0x44u8, 1312usize, 75_000u64),
        (0x65, 1952, 100_000),
        (0x87, 2592, 150_000),
    ] {
        for len in [0u64, 1, 1000, 1 << 40] {
            let mut f = vec![mode];
            f.extend_from_slice(&vec![0u8; pk_len]);
            f.extend_from_slice(&[0u8; 24]);
            f.extend_from_slice(&len.to_be_bytes());
            assert_eq!(gas(&f), base + 10 * len, "mode 0x{mode:02x} length {len}");
        }
        // The largest length whose price fits, and the next.
        let fits = (u64::MAX - base) / 10;
        let mut f = vec![mode];
        f.extend_from_slice(&vec![0u8; pk_len]);
        f.extend_from_slice(&[0u8; 24]);
        f.extend_from_slice(&fits.to_be_bytes());
        assert_eq!(gas(&f), base + 10 * fits);
        let n = f.len();
        f[n - 8..].copy_from_slice(&(fits + 1).to_be_bytes());
        assert_eq!(gas(&f), u64::MAX);
    }
}

#[test]
fn a_batch_answers_a_byte_a_signature_and_all_or_nothing() {
    let (pk, msg, sig) = guardian();
    let entry = |sig: &[u8]| {
        let mut e = pk.clone();
        e.extend_from_slice(&[0u8; 24]);
        e.extend_from_slice(&(msg.len() as u64).to_be_bytes());
        e.extend_from_slice(sig);
        e.extend_from_slice(&msg);
        e
    };
    let mut bad = sig.clone();
    bad[9] ^= 1;
    let batch = |mode: u8, count: u16, entries: &[Vec<u8>]| {
        let mut b = vec![0x10, mode];
        b.extend_from_slice(&count.to_be_bytes());
        for e in entries {
            b.extend_from_slice(e);
        }
        b
    };

    let input = batch(0x65, 3, &[entry(&sig), entry(&bad), entry(&sig)]);
    assert_eq!(gas(&input), 50_000 + 3 * 40_000);
    let out = run(&input).unwrap();
    assert_eq!(out.len(), 32);
    assert_eq!(&out[29..], &[1, 0, 1], "right-aligned");
    assert!(out[..29].iter().all(|&b| b == 0));

    // More than a word of answers pads to the next whole word.
    let many = batch(0x65, 33, &vec![entry(&sig); 33]);
    let out = run(&many).unwrap();
    assert_eq!(out.len(), 64);
    assert!(out[..31].iter().all(|&b| b == 0));
    assert!(out[31..].iter().all(|&b| b == 1));

    // An empty batch is a word of zeros, but only a well-formed one.
    assert_eq!(run(&batch(0x65, 0, &[])).unwrap().to_vec(), vec![0u8; 32]);
    assert!(
        run(&batch(0x66, 0, &[])).is_err(),
        "unknown mode, no entries"
    );
    let mut trailing = batch(0x65, 0, &[]);
    trailing.push(0);
    assert!(run(&trailing).is_err(), "trailing bytes after no entries");
    assert!(run(&[0x10, 0x65, 0]).is_err(), "short header");
    assert_eq!(gas(&[0x10, 0x65, 0]), 50_000);

    // Truncated anywhere, or trailing, is an error for the whole batch.
    for cut in [5, input.len() - 1, input.len() - 40] {
        assert!(run(&input[..cut]).is_err(), "cut to {cut}");
    }
    let mut long = input.clone();
    long.push(0);
    assert!(run(&long).is_err());
    // A message length at or above 2^63 must be refused, not read as negative.
    let mut huge = batch(0x65, 1, &[entry(&sig)]);
    let at = 4 + 1952;
    huge[at + 24..at + 32].copy_from_slice(&(1u64 << 63).to_be_bytes());
    assert!(run(&huge).is_err());
}

#[test]
fn the_module_answers_only_where_the_chain_has_turned_it_on() {
    assert_eq!(LATTICE.len(), 4);
    assert_eq!(LATTICE[0].address, ADDRESS);
    assert_eq!(LATTICE[0].key, "mldsaConfig");
    assert_eq!(LATTICE[1].address, lux_evm::mlkem::ADDRESS);
    assert_eq!(LATTICE[1].key, "mlkemConfig");
    assert_eq!(LATTICE[2].address, lux_evm::xwing::ADDRESS);
    assert_eq!(LATTICE[2].key, "xwingConfig");
    assert_eq!(LATTICE[3].address, lux_evm::slhdsa::ADDRESS);
    assert_eq!(LATTICE[3].key, "slhdsaConfig");
    let off = Precompiles::new(SpecId::CANCUN, Default::default()).serving(&[]);
    assert!(!off.contains(&ADDRESS));
    let on = Precompiles::new(SpecId::CANCUN, Default::default()).serving(&[ADDRESS]);
    assert!(on.contains(&ADDRESS));
}
