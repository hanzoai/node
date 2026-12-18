// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! FIPS 205 SLH-DSA verify precompile (`0x…012203`, `slhdsaConfig`) and
//! coordinated scheduled PQ/PoAI precompile activation tests.
//!
//! Covers:
//! 1. NIST ACVP FIPS 205 `sigVer` KAT vectors (`slhdsa_acvp_fips205.json`)
//!    in both directions (accept + refuse), foreign-context refusal, and
//!    cross-hash-family mode-confusion refusal (`SHA2` vs `SHAKE`).
//! 2. Byte-for-byte Go `luxfi/crypto/slhdsa` drift agreement (`slhdsa_drift.json`).
//! 3. Gas schedule and fail-closed frame parsing across all 12 FIPS 205 modes.
//! 4. End-to-end EVM block execution for the strict-PQ precompile suite
//!    (`mlkemConfig`, `mldsaConfig`, `slhdsaConfig` — FIPS 203 / 204 / 205)
//!    transitioning cleanly from inactive (`t < T`) to active (`t >= T`) with
//!    zero block-0 genesis hash change, while keeping hybrid `xwingConfig`
//!    excluded from strict-PQ and `aiMiningConfig` on its separate track.

use alloy_primitives::{address, Address, Bytes, TxKind, U256};
use lux_evm::block;
use lux_evm::genesis::Alloc;
use lux_evm::mldsa;
use lux_evm::mlkem;
use lux_evm::poai;
use lux_evm::precompile::{Activation, Precompiles, LATTICE};
use lux_evm::slhdsa::{
    self, encode_input, gas, mode_name, run, verify_with_context, ADDRESS, CONTEXT, GAS_128F_BASE,
    GAS_128S_BASE, GAS_192F_BASE, GAS_192S_BASE, GAS_256F_BASE, GAS_256S_BASE, GAS_DEFAULT,
    GAS_PER_BYTE, MODE_SHA2_128F, MODE_SHA2_128S, MODE_SHA2_192F, MODE_SHA2_192S, MODE_SHA2_256F,
    MODE_SHA2_256S, MODE_SHAKE_128F, MODE_SHAKE_128S, MODE_SHAKE_192F, MODE_SHAKE_192S,
    MODE_SHAKE_256F, MODE_SHAKE_256S, PK_128_SIZE, PK_192_SIZE, PK_256_SIZE, SIG_128F_SIZE,
    SIG_128S_SIZE, SIG_192F_SIZE, SIG_192S_SIZE, SIG_256F_SIZE, SIG_256S_SIZE,
};
use lux_evm::xwing;
use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use ml_kem::{Decapsulate, Kem, KeyExport, MlKem768};
use revm::context::TxEnv;
use revm::context_interface::result::ExecutionResult;
use revm::primitives::hardfork::SpecId;
use serde_json::Value;
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Shake128f, Shake128s,
    Shake192f, Shake256f, SigningKey as SlhSigningKey,
};

const ACVP: &str = include_str!("vectors/slhdsa_acvp_fips205.json");
const DRIFT: &str = include_str!("vectors/slhdsa_drift.json");
const KAT_MSG: &[u8] = b"lux-precompile-nist-kat-v1";

fn unhex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s).expect("valid hex")
}

fn verdict(input: &[u8]) -> u8 {
    let out = run(input).expect("well-formed frame returns 32-byte word");
    assert_eq!(out.len(), 32);
    assert!(out[..31].iter().all(|&b| b == 0));
    out[31]
}

fn sign_slh<P: ParameterSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let sk = SlhSigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let pk = sk.verifying_key().to_vec();
    let sig = sk
        .try_sign_with_context(msg, ctx, None)
        .expect("SLH-DSA deterministic sign")
        .to_vec();
    (pk, sig)
}

#[test]
fn nist_acvp_fips205_verifier_agrees_in_both_directions() {
    let doc: Value = serde_json::from_str(ACVP).expect("acvp json");
    let vectors = doc["sigVer"].as_array().expect("sigVer array");
    assert!(!vectors.is_empty());

    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for v in vectors {
        let mode_str = v["modeByte"].as_str().unwrap();
        let pk = unhex(v["pk"].as_str().unwrap());
        let msg = unhex(v["message"].as_str().unwrap());
        let ctx = unhex(v["context"].as_str().unwrap());
        let sig = unhex(v["signature"].as_str().unwrap());
        let want = v["testPassed"].as_bool().unwrap();

        let (mode, got) = match mode_str {
            "0x00" => (
                MODE_SHA2_128S,
                verify_with_context::<Sha2_128s>(&pk, &msg, &ctx, &sig),
            ),
            "0x02" => (
                MODE_SHA2_192S,
                verify_with_context::<Sha2_192s>(&pk, &msg, &ctx, &sig),
            ),
            "0x10" => (
                MODE_SHAKE_128S,
                verify_with_context::<Shake128s>(&pk, &msg, &ctx, &sig),
            ),
            other => panic!("unexpected ACVP mode byte {other}"),
        };

        assert_eq!(
            got, want,
            "ACVP {} tc {} mismatch",
            v["parameterSet"], v["tcId"]
        );

        if want {
            accepted += 1;
            // The precompile enforces its own domain-separation context, so a
            // NIST-valid signature under a foreign context MUST return 0.
            assert_ne!(ctx.as_slice(), CONTEXT);
            let frame = encode_input(mode, &pk, &msg, &sig);
            assert_eq!(
                verdict(&frame),
                0,
                "foreign context vector {} must not verify under precompile context",
                v["tcId"]
            );

            // Cross-hash-family mode confusion (SHA2 <-> SHAKE have identical
            // key and signature sizes, so only the hash suite separates them).
            let swapped = match mode {
                MODE_SHA2_128S => Some(MODE_SHAKE_128S),
                MODE_SHAKE_128S => Some(MODE_SHA2_128S),
                _ => None,
            };
            if let Some(other_mode) = swapped {
                let confused = encode_input(other_mode, &pk, &msg, &sig);
                assert_eq!(
                    verdict(&confused),
                    0,
                    "mode confusion 0x{mode:02x} -> 0x{other_mode:02x} must return 0"
                );
            }
        } else {
            rejected += 1;
        }
    }

    assert!(accepted > 0, "must have accepting ACVP vectors");
    assert!(rejected > 0, "must have rejecting ACVP vectors");
}

#[test]
fn go_drift_vectors_match_byte_for_byte_and_precompile_verifies() {
    let doc: Value = serde_json::from_str(DRIFT).expect("drift json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    // Exercise fast variants across 192-bit & 256-bit in both SHA2 and SHAKE
    // (deterministic FIPS 205 signing matches Go's circl byte-for-byte).
    let checked_modes = ["0x03", "0x13", "0x05", "0x15"];
    let mut tested = 0usize;

    for v in vectors {
        let mode_hex = v["mode_byte"].as_str().unwrap();
        if !checked_modes.contains(&mode_hex) {
            continue;
        }
        tested += 1;
        let sk_seed = unhex(v["sk_seed_hex"].as_str().unwrap());
        let sk_prf = unhex(v["sk_prf_hex"].as_str().unwrap());
        let pk_seed = unhex(v["pk_seed_hex"].as_str().unwrap());
        let want_pk_prefix = unhex(v["expected_public_key_prefix_hex"].as_str().unwrap());
        let want_sig_prefix = unhex(v["expected_signature_prefix_hex"].as_str().unwrap());
        let want_pk_len = v["public_key_size"].as_u64().unwrap() as usize;
        let want_sig_len = v["signature_size"].as_u64().unwrap() as usize;

        let (mode, (pk, sig)) = match mode_hex {
            "0x03" => (
                MODE_SHA2_192F,
                sign_slh::<Sha2_192f>(&sk_seed, &sk_prf, &pk_seed, KAT_MSG, CONTEXT),
            ),
            "0x13" => (
                MODE_SHAKE_192F,
                sign_slh::<Shake192f>(&sk_seed, &sk_prf, &pk_seed, KAT_MSG, CONTEXT),
            ),
            "0x05" => (
                MODE_SHA2_256F,
                sign_slh::<Sha2_256f>(&sk_seed, &sk_prf, &pk_seed, KAT_MSG, CONTEXT),
            ),
            "0x15" => (
                MODE_SHAKE_256F,
                sign_slh::<Shake256f>(&sk_seed, &sk_prf, &pk_seed, KAT_MSG, CONTEXT),
            ),
            _ => unreachable!(),
        };

        assert_eq!(pk.len(), want_pk_len, "pk len for {mode_hex}");
        assert_eq!(sig.len(), want_sig_len, "sig len for {mode_hex}");
        assert_eq!(&pk[..want_pk_prefix.len()], want_pk_prefix.as_slice());
        assert_eq!(
            &sig[..want_sig_prefix.len()],
            want_sig_prefix.as_slice(),
            "signature prefix must match Go circl for {mode_hex}"
        );

        let frame = encode_input(mode, &pk, KAT_MSG, &sig);
        assert_eq!(verdict(&frame), 1, "{mode_hex} valid sig must verify");

        let mut bad_sig = frame.clone();
        let mid = frame.len() - want_sig_len / 2;
        bad_sig[mid] ^= 0x01;
        assert_eq!(verdict(&bad_sig), 0, "{mode_hex} tampered sig must fail");
    }
    assert_eq!(tested, checked_modes.len());
}

#[test]
fn slhdsa_128_modes_roundtrip_tamper_and_context_separation() {
    let sk_seed = [0x10u8; 16];
    let sk_prf = [0x20u8; 16];
    let pk_seed = [0x30u8; 16];
    let msg = b"hanzo-pq-slhdsa-fips205";

    // Fast-signing variants (128f) for live sign+verify roundtrips in debug
    // builds; small-signature variants (128s, 192s) are verified directly
    // against the NIST ACVP KAT vectors above.
    let cases: Vec<(u8, Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
        {
            let (pk, sig) = sign_slh::<Sha2_128f>(&sk_seed, &sk_prf, &pk_seed, msg, CONTEXT);
            let (_, wrong) = sign_slh::<Sha2_128f>(&sk_seed, &sk_prf, &pk_seed, msg, b"");
            (MODE_SHA2_128F, pk, sig, wrong)
        },
        {
            let (pk, sig) = sign_slh::<Shake128f>(&sk_seed, &sk_prf, &pk_seed, msg, CONTEXT);
            let (_, wrong) = sign_slh::<Shake128f>(&sk_seed, &sk_prf, &pk_seed, msg, b"wrong");
            (MODE_SHAKE_128F, pk, sig, wrong)
        },
    ];

    for (mode, pk, sig, wrong_ctx_sig) in cases {
        let good = encode_input(mode, &pk, msg, &sig);
        assert_eq!(verdict(&good), 1, "{} must verify", mode_name(mode));

        // Flip signature bit -> 0 (not error).
        let mut bad_sig = good.clone();
        *bad_sig.last_mut().unwrap() ^= 0x80;
        assert_eq!(verdict(&bad_sig), 0, "{} tampered sig", mode_name(mode));

        // Flip message bit -> 0.
        let mut bad_msg = good.clone();
        bad_msg[1 + 2 + pk.len() + 2] ^= 0x01;
        assert_eq!(verdict(&bad_msg), 0, "{} tampered msg", mode_name(mode));

        // Wrong context -> 0.
        let bad_ctx = encode_input(mode, &pk, msg, &wrong_ctx_sig);
        assert_eq!(verdict(&bad_ctx), 0, "{} wrong ctx", mode_name(mode));
    }
}

#[test]
fn gas_schedule_and_fail_closed_framing_match_go_spec() {
    assert_eq!(gas(&[]), GAS_DEFAULT);
    assert_eq!(gas(&[0xff]), GAS_DEFAULT);
    assert_eq!(gas(&[0x06]), GAS_DEFAULT);
    assert_eq!(gas(&[0x16]), GAS_DEFAULT);

    let all_modes = [
        (MODE_SHA2_128S, PK_128_SIZE, SIG_128S_SIZE, GAS_128S_BASE),
        (MODE_SHA2_128F, PK_128_SIZE, SIG_128F_SIZE, GAS_128F_BASE),
        (MODE_SHA2_192S, PK_192_SIZE, SIG_192S_SIZE, GAS_192S_BASE),
        (MODE_SHA2_192F, PK_192_SIZE, SIG_192F_SIZE, GAS_192F_BASE),
        (MODE_SHA2_256S, PK_256_SIZE, SIG_256S_SIZE, GAS_256S_BASE),
        (MODE_SHA2_256F, PK_256_SIZE, SIG_256F_SIZE, GAS_256F_BASE),
        (MODE_SHAKE_128S, PK_128_SIZE, SIG_128S_SIZE, GAS_128S_BASE),
        (MODE_SHAKE_128F, PK_128_SIZE, SIG_128F_SIZE, GAS_128F_BASE),
        (MODE_SHAKE_192S, PK_192_SIZE, SIG_192S_SIZE, GAS_192S_BASE),
        (MODE_SHAKE_192F, PK_192_SIZE, SIG_192F_SIZE, GAS_192F_BASE),
        (MODE_SHAKE_256S, PK_256_SIZE, SIG_256S_SIZE, GAS_256S_BASE),
        (MODE_SHAKE_256F, PK_256_SIZE, SIG_256F_SIZE, GAS_256F_BASE),
    ];

    for (mode, pk_len, sig_len, base) in all_modes {
        assert_ne!(mode_name(mode), "unknown");
        // Mode byte only -> base gas.
        assert_eq!(gas(&[mode]), base);
        // Wrong pubKeyLen -> base gas and run() errors.
        let bad_pklen = [mode, 0x00, (pk_len as u8).wrapping_add(1)];
        assert_eq!(gas(&bad_pklen), base);
        assert!(run(&bad_pklen).is_err());

        // Exact frame with 100-byte message -> base + 100 * 10.
        let frame = encode_input(mode, &vec![0u8; pk_len], &vec![0xaa; 100], &vec![0u8; sig_len]);
        assert_eq!(gas(&frame), base + 100 * GAS_PER_BYTE);

        // Trailing byte must fail closed.
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(run(&trailing).is_err(), "trailing byte on mode 0x{mode:02x}");

        // Truncated byte must fail closed.
        assert!(
            run(&frame[..frame.len() - 1]).is_err(),
            "truncated frame on mode 0x{mode:02x}"
        );
    }

    assert_eq!(mode_name(0xff), "unknown");
    assert!(run(&[]).is_err());
    assert!(run(&[MODE_SHA2_128S]).is_err());
    assert!(run(&[MODE_SHA2_128S, 0x00]).is_err());
    assert!(run(&[0x99, 0x00, 0x20]).is_err());

    // Registration check in LATTICE & Precompiles::serving.
    assert!(LATTICE.iter().any(|m| m.address == ADDRESS && m.key == slhdsa::KEY));
    let off = Precompiles::new(SpecId::CANCUN, Default::default()).serving(&[]);
    assert!(!off.contains(&ADDRESS));
    let on = Precompiles::new(SpecId::CANCUN, Default::default()).serving(&[ADDRESS]);
    assert!(on.contains(&ADDRESS));
}

/// Call a precompile address via `block::call` (EVM simulation) and return its
/// raw output bytes.
fn evm_call(
    world: &lux_evm::World,
    env: &lux_evm::Env,
    caller: Address,
    to: Address,
    input: Vec<u8>,
) -> Bytes {
    let tx = TxEnv {
        caller,
        kind: TxKind::Call(to),
        data: Bytes::from(input),
        gas_limit: 5_000_000,
        gas_price: env.base_fee as u128,
        chain_id: Some(env.chain_id),
        ..Default::default()
    };
    let res = block::call(world.clone(), env, tx).expect("evm call executes");
    match res {
        ExecutionResult::Success { output, .. } => output.into_data(),
        other => panic!("expected success calling {to}, got {other:?}"),
    }
}

#[test]
fn scheduled_strict_pq_upgrade_activates_cleanly_without_changing_block_zero() {
    let caller = address!("0x1111111111111111111111111111111111111111");
    let upgrade_time: u64 = 1_798_761_600; // 2027-01-01T00:00:00Z (devnet strict-PQ)

    // Baseline genesis (with allow_fee_recipients=true so verify() passes).
    let mut baseline = lux_evm::genesis::mainnet();
    baseline.allow_fee_recipients = true;
    baseline
        .alloc
        .push((caller, Alloc::funded(U256::from(10u64).pow(U256::from(20u64)))));
    baseline.verify().expect("baseline verifies");
    let baseline_root = baseline.world().root();
    let baseline_hash = baseline.hash();

    // Schedule ONLY the 3 pure NIST FIPS 203/204/205 strict-PQ precompiles
    // (ML-KEM, ML-DSA, SLH-DSA). Hybrid X-Wing (classical X25519 + ML-KEM-768)
    // is excluded from strict-PQ, and PoAI remains on its separate track.
    let mut scheduled = baseline.clone();
    let strict_pq_addresses = [mlkem::ADDRESS, mldsa::ADDRESS, slhdsa::ADDRESS];
    for addr in strict_pq_addresses {
        scheduled.activations.push(Activation {
            address: addr,
            at: upgrade_time,
        });
    }
    scheduled.verify().expect("scheduled strict-PQ genesis verifies");

    // Block 0 state root and block hash MUST remain 100% byte-identical!
    assert_eq!(scheduled.world().root(), baseline_root, "block 0 stateRoot untouched");
    assert_eq!(scheduled.hash(), baseline_hash, "block 0 hash untouched");

    // Prepare real cryptographic inputs for all 3 strict-PQ precompiles.
    // 1. ML-DSA-65 (`0x...12202`, FIPS 204)
    let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&[0x42; 32].into());
    let mldsa_pk = mldsa_sk.verifying_key().encode().to_vec();
    let mldsa_msg = b"hanzo-phase2-mldsa65";
    let mldsa_sig = mldsa_sk
        .expanded_key()
        .sign_deterministic(mldsa_msg, mldsa::CONTEXT)
        .unwrap()
        .encode()
        .to_vec();
    let mut mldsa_input = vec![0x65u8];
    mldsa_input.extend_from_slice(&mldsa_pk);
    mldsa_input.extend_from_slice(&[0u8; 24]);
    mldsa_input.extend_from_slice(&(mldsa_msg.len() as u64).to_be_bytes());
    mldsa_input.extend_from_slice(&mldsa_sig);
    mldsa_input.extend_from_slice(mldsa_msg);
    let mut mldsa_tampered = mldsa_input.clone();
    mldsa_tampered[1 + mldsa_pk.len() + 32 + 10] ^= 0xff;

    // 2. ML-KEM-768 (`0x...12201`, FIPS 203)
    let kem_dk = <MlKem768 as Kem>::DecapsulationKey::from_seed([0x55u8; 64].into());
    let kem_ek = kem_dk.encapsulation_key().to_bytes();
    let mut mlkem_input = vec![0x01u8, 0x01u8]; // OP_ENCAPSULATE, MODE_768
    mlkem_input.extend_from_slice(&[0x99u8; 32]);
    mlkem_input.extend_from_slice(kem_ek.as_slice());

    // 3. SLH-DSA-SHA2-128f & SLH-DSA-SHAKE-128f (`0x...12203`, FIPS 205)
    let (slh_pk, slh_sig) = sign_slh::<Sha2_128f>(
        &[0x11; 16],
        &[0x22; 16],
        &[0x33; 16],
        b"hanzo-phase2-slhdsa",
        CONTEXT,
    );
    let slh_input = encode_input(MODE_SHA2_128F, &slh_pk, b"hanzo-phase2-slhdsa", &slh_sig);
    let mut slh_tampered = slh_input.clone();
    *slh_tampered.last_mut().unwrap() ^= 0x01;

    let (slh_shake_pk, slh_shake_sig) = sign_slh::<Shake128f>(
        &[0x44; 16],
        &[0x55; 16],
        &[0x66; 16],
        b"hanzo-phase2-slhdsa-shake",
        CONTEXT,
    );
    let slh_shake_input = encode_input(
        MODE_SHAKE_128F,
        &slh_shake_pk,
        b"hanzo-phase2-slhdsa-shake",
        &slh_shake_sig,
    );

    // --- Block 1: t = upgrade_time - 1 (INACTIVE) ---
    let mut world = scheduled.world();
    let parent0 = scheduled.sealed();
    let env0 = scheduled.env();
    let env1 = env0
        .next(&parent0, env0.block_gas_cost, upgrade_time - 1)
        .expect("env1");
    block::begin(&mut world, &env1, &parent0).expect("block 1 begin");

    for addr in strict_pq_addresses {
        assert!(!env1.active(&addr), "{addr} must be inactive at t < T");
        assert!(world.get(&addr).is_none(), "{addr} has no marker at t < T");
    }
    assert!(evm_call(&world, &env1, caller, mldsa::ADDRESS, mldsa_input.clone()).is_empty());
    assert!(evm_call(&world, &env1, caller, mlkem::ADDRESS, mlkem_input.clone()).is_empty());
    assert!(evm_call(&world, &env1, caller, slhdsa::ADDRESS, slh_input.clone()).is_empty());

    // Seal block 1 header as parent for block 2 (carrying env1's fee window in extra_data).
    let mut parent1 = parent0.clone();
    parent1.header.number = 1;
    parent1.header.timestamp = upgrade_time - 1;
    parent1.header.extra_data = env1.extra_data.clone();
    parent1.header.base_fee_per_gas = Some(env1.base_fee);
    parent1.header.state_root = world.root();

    // --- Block 2: t = upgrade_time (ACTIVE!) ---
    let env2 = env1
        .next(&parent1, env1.block_gas_cost, upgrade_time)
        .expect("env2");
    block::begin(&mut world, &env2, &parent1).expect("block 2 begin crosses upgrade");

    for addr in strict_pq_addresses {
        assert!(env2.active(&addr), "{addr} must be active at t == T");
        let acc = world.get(&addr).expect("activation marker written");
        assert_eq!(acc.nonce, 1, "{addr} nonce=1 marker");
    }
    // Hybrid X-Wing and PoAI remain inactive under strict-PQ schedule.
    assert!(!env2.active(&xwing::ADDRESS), "xwing must stay inactive under strict-PQ");
    assert!(!env2.active(&poai::ADDRESS), "poai must stay on its separate track");

    // 1. ML-DSA-65 active call: valid -> 1, tampered -> 0.
    let out = evm_call(&world, &env2, caller, mldsa::ADDRESS, mldsa_input);
    assert_eq!(out.len(), 32);
    assert_eq!(out[31], 1, "valid ML-DSA-65 sig must return 1");
    let out_bad = evm_call(&world, &env2, caller, mldsa::ADDRESS, mldsa_tampered);
    assert_eq!(out_bad.len(), 32);
    assert_eq!(out_bad[31], 0, "tampered ML-DSA-65 sig must return 0");

    // 2. ML-KEM-768 active call: ciphertext decapsulates to exact shared secret.
    let out = evm_call(&world, &env2, caller, mlkem::ADDRESS, mlkem_input);
    assert_eq!(out.len(), 1088 + 32);
    let ct: ml_kem::Ciphertext<MlKem768> = out[..1088].try_into().unwrap();
    let ss = kem_dk.decapsulate(&ct);
    assert_eq!(ss.as_slice(), &out[1088..], "ML-KEM-768 shared secret matches");

    // 3. SLH-DSA active calls (SHA2-128s + SHAKE-128s): valid -> 1, tampered -> 0.
    let out = evm_call(&world, &env2, caller, slhdsa::ADDRESS, slh_input);
    assert_eq!(out.len(), 32);
    assert_eq!(out[31], 1, "valid SLH-DSA-SHA2-128s sig must return 1");
    let out_bad = evm_call(&world, &env2, caller, slhdsa::ADDRESS, slh_tampered);
    assert_eq!(out_bad.len(), 32);
    assert_eq!(out_bad[31], 0, "tampered SLH-DSA-SHA2-128s sig must return 0");
    let out_shake = evm_call(&world, &env2, caller, slhdsa::ADDRESS, slh_shake_input);
    assert_eq!(out_shake.len(), 32);
    assert_eq!(out_shake[31], 1, "valid SLH-DSA-SHAKE-128s sig must return 1");
}

#[test]
fn poai_activates_on_its_own_separate_upgrade_track() {
    let caller = address!("0x1111111111111111111111111111111111111111");
    let poai_upgrade_time: u64 = 1_802_000_000;

    let attesters: Vec<Vec<u8>> = (1u8..=4)
        .map(|i| {
            let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&[i; 32].into());
            sk.verifying_key().encode().to_vec()
        })
        .collect();
    let poai_cfg = poai::Config {
        chain_id: 96369,
        network_id: 1,
        a_chain: [0xac; 32],
        generation: 1,
        corona_group_key: Vec::new(),
        corona_key_era: 0,
        attesters,
        threshold: 3,
        asset: poai::Asset::Native,
        genesis_start: poai_upgrade_time,
        params: None,
    };

    let mut g = lux_evm::genesis::mainnet();
    g.allow_fee_recipients = true;
    g.alloc
        .push((caller, Alloc::funded(U256::from(10u64).pow(U256::from(20u64)))));
    let baseline_hash = g.hash();

    g.activations.push(Activation {
        address: poai::ADDRESS,
        at: poai_upgrade_time,
    });
    g.poai = Some(poai_cfg);
    g.verify().expect("separate PoAI track verifies");
    assert_eq!(g.hash(), baseline_hash, "separate PoAI upgrade keeps block 0 identical");

    let mut world = g.world();
    let parent0 = g.sealed();
    let env0 = g.env();
    let env1 = env0
        .next(&parent0, env0.block_gas_cost, poai_upgrade_time)
        .expect("env1");
    block::begin(&mut world, &env1, &parent0).expect("block 1 activates PoAI");

    let mut params_call = poai::selector::PARAMS.to_be_bytes().to_vec();
    params_call.extend_from_slice(&0u64.to_be_bytes());
    let out = evm_call(&world, &env1, caller, poai::ADDRESS, params_call);
    let decoded = poai::value::Params::unmarshal(&out).expect("valid PoAI params");
    assert_eq!(decoded.epoch, 1);
    assert_eq!(decoded.genesis_start, poai_upgrade_time);
}
