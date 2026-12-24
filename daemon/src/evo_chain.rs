// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure-Rust Solidity EVM ABI encoding and verified Hanzo Mainnet (`36963`) contract pins
//! for `PouiSettlement` and `EvoEpochRegistry`.
//!
//! Zero new crate dependencies: uses the existing `sha3::Keccak256` and `hex` crates already
//! pinned in `daemon/Cargo.toml`, and produces bit-identical ABI calldata to Foundry `cast` /
//! `solc 0.8.31` for Pure-PQ EIP-2718 `0x50` and Safe execution on Hanzo L1 (`36963`).

#![deny(warnings)]

use crate::evo_mining::{
    OnchainSubspaceContribution, MAX_COSINE_TRUST_BPS, MIN_COSINE_TRUST_BPS,
};
use crate::si_at_home::{PouiWorkReceipt, WorkClass, POUI_SETTLEMENT_MAINNET_CHAIN_ID};
use sha3::{Digest, Keccak256};

/// Canonical Hanzo L1 Mainnet chain ID (`36963`).
pub const HANZO_MAINNET_CHAIN_ID: u64 = POUI_SETTLEMENT_MAINNET_CHAIN_ID;

/// Verified Hanzo Mainnet (`36963`) deterministic `PouiSettlement` CREATE2 address.
pub const POUI_SETTLEMENT_MAINNET: &str = "0xc591B82e48bFeCC1c649925FCD11ae90018fd66F";

/// Verified Hanzo Mainnet (`36963`) deterministic `EvoEpochRegistry` CREATE2 address.
pub const EVO_EPOCH_REGISTRY_MAINNET: &str = "0xb5A54Dd0488906Ea8214822d2110d29bB3a348Ac";

/// Canonical `SafeSingletonFactory` CREATE2 deployer address on Hanzo Mainnet (`36963`).
pub const SAFE_SINGLETON_FACTORY: &str = "0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7";

/// Canonical Solidity function signatures.
pub const SIG_ACTIVE_EPOCH_ID: &str = "activeEpochId()";
pub const SIG_BIND_NODE_WALLET: &str = "bindNodeWallet(string,address)";
pub const SIG_SETTLE_RECEIPT: &str = "settleReceipt((string,address,string,uint8,bytes32,bytes32,bytes32,uint64,uint32,bytes32,bool,bytes32),bytes32)";
pub const SIG_SUBMIT_CONTRIBUTION: &str = "submitContribution((string,address,uint64,bytes32,bytes32,bytes32,uint32,uint32,int16,uint32,bytes32,bytes32),bytes32)";

/// Precomputed 4-byte Solidity ABI function selectors (`keccak256(sig)[..4]`).
pub const SELECTOR_ACTIVE_EPOCH_ID: [u8; 4] = [0xf0, 0xeb, 0xc5, 0xf1];
pub const SELECTOR_BIND_NODE_WALLET: [u8; 4] = [0x6a, 0x96, 0x20, 0xc4];
pub const SELECTOR_SETTLE_RECEIPT: [u8; 4] = [0x3b, 0x9f, 0x9b, 0x4b];
pub const SELECTOR_SUBMIT_CONTRIBUTION: [u8; 4] = [0x04, 0x9f, 0xaa, 0x74];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const HEX_NIBBLE_LUT: [u8; 256] = {
    let mut lut = [0xffu8; 256];
    let mut i = 0u8;
    while i < 10 {
        lut[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut j = 0u8;
    while j < 6 {
        lut[(b'a' + j) as usize] = 10 + j;
        lut[(b'A' + j) as usize] = 10 + j;
        j += 1;
    }
    lut
};

const NODE_ID_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let ch = b as u8;
        if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.') {
            lut[b] = 1;
        }
        b += 1;
    }
    lut
};

#[inline]
fn decode_hex_exact<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let hi = HEX_NIBBLE_LUT[bytes[i * 2] as usize];
        let lo = HEX_NIBBLE_LUT[bytes[i * 2 + 1] as usize];
        if (hi | lo) & 0xf0 != 0 {
            return None;
        }
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

/// Compute standard Ethereum Keccak-256 (NOT NIST SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Compute the canonical 4-byte Solidity ABI function selector `keccak256(signature)[..4]`.
pub fn function_selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// Parse a `0x`-prefixed 20-byte EVM address (accepts checksummed or lowercase hex).
pub fn parse_evm_address(raw: &str) -> Result<[u8; 20], String> {
    let trimmed = raw.trim();
    let Some(hex_part) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) else {
        return Err(format!(
            "invalid EVM address '{trimmed}': expected 0x-prefixed 40-char hex"
        ));
    };
    decode_hex_exact::<20>(hex_part.as_bytes()).ok_or_else(|| {
        format!("invalid EVM address '{trimmed}': expected 0x followed by 40 hex characters")
    })
}

/// Parse a `0x`-prefixed 20-byte EVM address and fail closed on the zero address (`0x00..00`).
pub fn parse_nonzero_evm_address(raw: &str) -> Result<[u8; 20], String> {
    let addr = parse_evm_address(raw)?;
    if addr == [0u8; 20] {
        return Err("zero EVM address (0x0000...0000) is not allowed (fail-closed)".into());
    }
    Ok(addr)
}

/// Format a 20-byte EVM address as lowercase `0x`-prefixed hex.
pub fn format_evm_address(addr: &[u8; 20]) -> String {
    let mut buf = [0u8; 42];
    buf[0] = b'0';
    buf[1] = b'x';
    let mut i = 0;
    while i < 20 {
        let b = addr[i];
        buf[2 + i * 2] = HEX_LOWER[(b >> 4) as usize];
        buf[2 + i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
        i += 1;
    }
    String::from_utf8(buf.to_vec()).expect("ASCII hex address is valid UTF-8")
}

/// Encode `EvoEpochRegistry.activeEpochId()` (`0xf0ebc5f1`).
pub const fn encode_active_epoch_id_call() -> [u8; 4] {
    SELECTOR_ACTIVE_EPOCH_ID
}

/// Encode `PouiSettlement.bindNodeWallet(string nodeId, address wallet)` calldata.
///
/// Fail-closed on invalid `node_id` (`1..=128` chars of `[0-9A-Za-z._-]`) or zero `wallet`.
pub fn encode_bind_node_wallet_call(node_id: &str, wallet: [u8; 20]) -> Result<Vec<u8>, String> {
    validate_node_id(node_id)?;
    if wallet == [0u8; 20] {
        return Err("wallet address must not be zero (fail-closed)".into());
    }

    let node_bytes = node_id.as_bytes();
    let node_tail_len = abi_bytes_encoded_len(node_bytes.len());
    let mut head = [0u8; 4 + 64];
    head[0..4].copy_from_slice(&SELECTOR_BIND_NODE_WALLET);
    // Head word 0: dynamic offset to `nodeId` (2 head words = 64 = 0x40).
    head[35] = 64;
    // Head word 1: `address wallet` left-padded with 12 zero bytes.
    head[48..68].copy_from_slice(&wallet);

    let mut out = Vec::with_capacity(head.len() + node_tail_len);
    out.extend_from_slice(&head);
    // Tail: `string nodeId`.
    append_abi_bytes(&mut out, node_bytes);
    Ok(out)
}

/// Encode `PouiSettlement.settleReceipt(PouiWorkReceipt calldata r, bytes32 expectedDigest)`
/// calldata with `pqAttestationHash = bytes32(0)`.
///
/// Fail-closed if receipt validation fails, `recipient` is zero, hex digests are invalid, or an
/// EVM `0x...` `receipt.wallet_address` does not match `recipient`.
pub fn encode_settle_receipt_call(
    receipt: &PouiWorkReceipt,
    recipient: [u8; 20],
    expected_digest: [u8; 32],
) -> Result<Vec<u8>, String> {
    encode_settle_receipt_call_with_attestation(receipt, recipient, [0u8; 32], expected_digest)
}

/// Encode `PouiSettlement.settleReceipt(PouiWorkReceipt calldata r, bytes32 expectedDigest)`
/// calldata with an explicit `pq_attestation_hash` (Pulsar-65 / ML-DSA-65 transcript hash).
pub fn encode_settle_receipt_call_with_attestation(
    receipt: &PouiWorkReceipt,
    recipient: [u8; 20],
    pq_attestation_hash: [u8; 32],
    expected_digest: [u8; 32],
) -> Result<Vec<u8>, String> {
    receipt
        .validate_fields()
        .map_err(|e| format!("invalid PoUI receipt: {e}"))?;
    if recipient == [0u8; 20] {
        return Err("recipient address must not be zero (fail-closed)".into());
    }

    // Mirror `PouiSettlement._validateWalletAlignment`: if wallet_address is EVM `0x...`, it MUST
    // decode to `recipient`.
    let wallet_bytes = receipt.wallet_address.as_bytes();
    if wallet_bytes.len() >= 2 && wallet_bytes[0] == b'0' && (wallet_bytes[1] == b'x' || wallet_bytes[1] == b'X') {
        let parsed_wallet = parse_evm_address(&receipt.wallet_address)?;
        if parsed_wallet != recipient {
            return Err(format!(
                "receipt wallet_address {} does not match recipient {}",
                receipt.wallet_address,
                format_evm_address(&recipient)
            ));
        }
    }

    let model_sha256 = parse_hex_bytes32(&receipt.model_sha256, "model_sha256")?;
    let input_digest = parse_hex_bytes32(&receipt.input_digest, "input_digest")?;
    let output_digest = parse_hex_bytes32(&receipt.output_digest, "output_digest")?;
    let spot_check_seed = parse_hex_bytes32(&receipt.spot_check_seed, "spot_check_seed")?;

    let work_class_code: u8 = match receipt.work_class {
        WorkClass::OpenInference => 0,
        WorkClass::RlvrRolloutVerify => 1,
        WorkClass::BlindEval => 2,
        WorkClass::NullspaceDeltaStep => 3,
    };

    let node_bytes = receipt.node_id.as_bytes();
    let node_tail_len = abi_bytes_encoded_len(node_bytes.len());
    let wallet_tail_len = abi_bytes_encoded_len(wallet_bytes.len());

    // Tuple `PouiWorkReceipt` has 12 fields -> tuple head is 12 * 32 = 384 bytes (0x180).
    const TUPLE_HEAD_LEN: usize = 12 * 32;
    let node_offset = TUPLE_HEAD_LEN;
    let wallet_offset = TUPLE_HEAD_LEN + node_tail_len;

    let mut head = [0u8; 4 + 64 + TUPLE_HEAD_LEN];
    head[0..4].copy_from_slice(&SELECTOR_SETTLE_RECEIPT);
    // Top-level head (2 words = 64 bytes = 0x40):
    //   arg 0: dynamic tuple `r` -> offset 0x40
    //   arg 1: static `bytes32 expectedDigest`
    head[35] = 64;
    head[36..68].copy_from_slice(&expected_digest);

    // Tuple `r` head (12 words, offsets relative to start of tuple `r` at byte 68):
    write_u64_word(&mut head, 68, node_offset as u64); // 0: string nodeId
    head[100 + 12..132].copy_from_slice(&recipient); // 1: address recipient
    write_u64_word(&mut head, 132, wallet_offset as u64); // 2: string walletAddressStr
    head[195] = work_class_code; // 3: uint8 workClass
    head[196..228].copy_from_slice(&model_sha256); // 4: bytes32 modelSha256
    head[228..260].copy_from_slice(&input_digest); // 5: bytes32 inputDigest
    head[260..292].copy_from_slice(&output_digest); // 6: bytes32 outputDigest
    write_u64_word(&mut head, 292, receipt.verified_tokens); // 7: uint64 verifiedTokens
    write_u32_word(&mut head, 324, receipt.verified_rollouts_passed); // 8: uint32 verifiedRolloutsPassed
    head[356..388].copy_from_slice(&spot_check_seed); // 9: bytes32 spotCheckSeed
    head[419] = u8::from(receipt.spot_check_passed); // 10: bool spotCheckPassed
    head[420..452].copy_from_slice(&pq_attestation_hash); // 11: bytes32 pqAttestationHash

    let mut out = Vec::with_capacity(head.len() + node_tail_len + wallet_tail_len);
    out.extend_from_slice(&head);
    // Tuple `r` dynamic tails:
    append_abi_bytes(&mut out, node_bytes);
    append_abi_bytes(&mut out, wallet_bytes);

    Ok(out)
}

/// Encode `EvoEpochRegistry.submitContribution(SubspaceContribution calldata c, bytes32 expectedDigest)`
/// calldata matching `EvoEpochRegistry.sol` ABI 1:1.
///
/// Fail-closed on invalid `node_id`, zero `recipient`, or out-of-range `cosine_trust_bps`
/// (`-10_000..=10_000`).
pub fn encode_submit_contribution_call(
    contribution: &OnchainSubspaceContribution,
    expected_digest: [u8; 32],
) -> Result<Vec<u8>, String> {
    validate_node_id(&contribution.node_id)?;
    if contribution.recipient == [0u8; 20] {
        return Err("contribution recipient must not be zero (fail-closed)".into());
    }
    if contribution.cosine_trust_bps < MIN_COSINE_TRUST_BPS
        || contribution.cosine_trust_bps > MAX_COSINE_TRUST_BPS
    {
        return Err(format!(
            "cosine_trust_bps {} outside valid range {MIN_COSINE_TRUST_BPS}..={MAX_COSINE_TRUST_BPS}",
            contribution.cosine_trust_bps
        ));
    }

    let node_bytes = contribution.node_id.as_bytes();
    let node_tail_len = abi_bytes_encoded_len(node_bytes.len());
    // Tuple `SubspaceContribution` has 12 fields -> tuple head is 12 * 32 = 384 bytes (0x180).
    const TUPLE_HEAD_LEN: usize = 12 * 32;

    let mut head = [0u8; 4 + 64 + TUPLE_HEAD_LEN];
    head[0..4].copy_from_slice(&SELECTOR_SUBMIT_CONTRIBUTION);
    // Top-level head (2 words = 64 bytes = 0x40):
    //   arg 0: dynamic tuple `c` -> offset 0x40
    //   arg 1: static `bytes32 expectedDigest`
    head[35] = 64;
    head[36..68].copy_from_slice(&expected_digest);

    // Tuple `c` head (12 words, offsets relative to start of tuple `c` at byte 68):
    write_u64_word(&mut head, 68, TUPLE_HEAD_LEN as u64); // 0: string nodeId
    head[100 + 12..132].copy_from_slice(&contribution.recipient); // 1: address recipient
    write_u64_word(&mut head, 132, contribution.parent_epoch_id); // 2: uint64 parentEpochId
    head[164..196].copy_from_slice(&contribution.base_backbone_sha256); // 3: bytes32 baseBackboneSha256
    head[196..228].copy_from_slice(&contribution.parent_delta_sha256); // 4: bytes32 parentDeltaSha256
    head[228..260].copy_from_slice(&contribution.delta_sha256); // 5: bytes32 deltaSha256
    write_u32_word(&mut head, 260, contribution.expert_diff_count); // 6: uint32 expertDiffCount
    write_u32_word(&mut head, 292, contribution.l2_norm_micro); // 7: uint32 l2NormMicro
    // 8: int16 cosineTrustBps (big-endian two's complement sign-extended to 256 bits)
    if contribution.cosine_trust_bps < 0 {
        head[324..354].fill(0xff);
    }
    head[354..356].copy_from_slice(&contribution.cosine_trust_bps.to_be_bytes());
    write_u32_word(&mut head, 356, contribution.ortho_leak_ppm); // 9: uint32 orthoLeakPpm
    head[388..420].copy_from_slice(&contribution.verifier_receipt_hash); // 10: bytes32 verifierReceiptHash
    head[420..452].copy_from_slice(&contribution.pq_attestation_hash); // 11: bytes32 pqAttestationHash

    let mut out = Vec::with_capacity(head.len() + node_tail_len);
    out.extend_from_slice(&head);
    // Tuple `c` dynamic tail:
    append_abi_bytes(&mut out, node_bytes);

    Ok(out)
}

#[inline]
fn validate_node_id(node_id: &str) -> Result<(), String> {
    let bytes = node_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err("invalid node_id: expected 1-128 chars of [A-Za-z0-9._-]".into());
    }
    let mut ok = 1u8;
    for &b in bytes {
        ok &= NODE_ID_LUT[b as usize];
    }
    if ok == 0 {
        return Err("invalid node_id: expected 1-128 chars of [A-Za-z0-9._-]".into());
    }
    Ok(())
}

#[inline]
fn parse_hex_bytes32(hex_str: &str, field: &'static str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if trimmed.len() != 64 {
        return Err(format!("{field} must be 64 hex characters"));
    }
    decode_hex_exact::<32>(trimmed.as_bytes())
        .ok_or_else(|| format!("invalid hex in {field}: expected 64 hex characters"))
}

#[inline]
fn write_u64_word(buf: &mut [u8], word_offset: usize, v: u64) {
    buf[word_offset + 24..word_offset + 32].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn write_u32_word(buf: &mut [u8], word_offset: usize, v: u32) {
    buf[word_offset + 28..word_offset + 32].copy_from_slice(&v.to_be_bytes());
}

#[inline]
const fn abi_bytes_encoded_len(len: usize) -> usize {
    32 + ((len + 31) & !31)
}

/// Directly append ABI-encoded dynamic `bytes` / `string` into `out`:
/// 32-byte length word followed by right-zero-padded 32-byte chunks (`0` chunks when empty).
#[inline]
fn append_abi_bytes(out: &mut Vec<u8>, data: &[u8]) {
    const ZERO_PAD: [u8; 32] = [0u8; 32];
    let mut len_word = [0u8; 32];
    len_word[24..32].copy_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_word);
    out.extend_from_slice(data);
    let rem = data.len() & 31;
    if rem != 0 {
        out.extend_from_slice(&ZERO_PAD[..32 - rem]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo_mining::compute_onchain_contribution_digest;
    use crate::si_at_home::POUI_SETTLEMENT_MAINNET_ADDRESS;

    #[test]
    fn keccak256_and_erc20_transfer_selector_match_standard_vectors() {
        // Standard Keccak-256("") vector (NOT NIST SHA3-256).
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // Standard ERC-20 `transfer(address,uint256)` selector == 0xa9059cbb.
        assert_eq!(
            hex::encode(function_selector("transfer(address,uint256)")),
            "a9059cbb"
        );
    }

    #[test]
    fn mainnet_contract_pins_and_selectors_match_abi_json() {
        assert_eq!(HANZO_MAINNET_CHAIN_ID, 36963);
        assert_eq!(POUI_SETTLEMENT_MAINNET, POUI_SETTLEMENT_MAINNET_ADDRESS);
        assert_eq!(
            EVO_EPOCH_REGISTRY_MAINNET,
            "0xb5A54Dd0488906Ea8214822d2110d29bB3a348Ac"
        );
        assert_eq!(
            SAFE_SINGLETON_FACTORY,
            "0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7"
        );

        assert!(parse_nonzero_evm_address(POUI_SETTLEMENT_MAINNET).is_ok());
        assert!(parse_nonzero_evm_address(EVO_EPOCH_REGISTRY_MAINNET).is_ok());
        assert!(parse_nonzero_evm_address(SAFE_SINGLETON_FACTORY).is_ok());
        assert!(
            parse_nonzero_evm_address("0x0000000000000000000000000000000000000000").is_err()
        );

        // Verified against `EvoEpochRegistry.abi.json`, `PouiSettlement.abi.json`, and `cast sig`.
        assert_eq!(SELECTOR_ACTIVE_EPOCH_ID, function_selector(SIG_ACTIVE_EPOCH_ID));
        assert_eq!(SELECTOR_BIND_NODE_WALLET, function_selector(SIG_BIND_NODE_WALLET));
        assert_eq!(SELECTOR_SETTLE_RECEIPT, function_selector(SIG_SETTLE_RECEIPT));
        assert_eq!(
            SELECTOR_SUBMIT_CONTRIBUTION,
            function_selector(SIG_SUBMIT_CONTRIBUTION)
        );
        assert_eq!(hex::encode(encode_active_epoch_id_call()), "f0ebc5f1");
        assert_eq!(
            hex::encode(function_selector(SIG_BIND_NODE_WALLET)),
            "6a9620c4"
        );
        assert_eq!(
            hex::encode(function_selector(SIG_SETTLE_RECEIPT)),
            "3b9f9b4b"
        );
        assert_eq!(
            hex::encode(function_selector(SIG_SUBMIT_CONTRIBUTION)),
            "049faa74"
        );
        let parsed = parse_nonzero_evm_address(POUI_SETTLEMENT_MAINNET).unwrap();
        assert_eq!(
            format_evm_address(&parsed),
            POUI_SETTLEMENT_MAINNET.to_ascii_lowercase()
        );
    }

    #[test]
    fn bind_node_wallet_calldata_matches_foundry_cast_byte_for_byte() {
        let wallet =
            parse_nonzero_evm_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
        let calldata = encode_bind_node_wallet_call("bc250-home-01", wallet).unwrap();

        // Exact output of:
        // cast calldata 'bindNodeWallet(string,address)' 'bc250-home-01' '0x70997970C51812dc3A010C7d01b50e0d17dc79C8'
        let expected = concat!(
            "6a9620c4",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8",
            "000000000000000000000000000000000000000000000000000000000000000d",
            "62633235302d686f6d652d303100000000000000000000000000000000000000",
        );
        assert_eq!(hex::encode(&calldata), expected);

        // Verify 32-byte boundary dynamic string padding (32 bytes -> 1 chunk; 33 bytes -> 2 chunks).
        let exact_32 = "a".repeat(32);
        let cd_32 = encode_bind_node_wallet_call(&exact_32, wallet).unwrap();
        assert_eq!(cd_32.len(), 4 + 64 + 32 + 32);

        let exact_33 = "b".repeat(33);
        let cd_33 = encode_bind_node_wallet_call(&exact_33, wallet).unwrap();
        assert_eq!(cd_33.len(), 4 + 64 + 32 + 64);
        assert!(cd_33[4 + 64 + 32 + 33..].iter().all(|&b| b == 0));

        // Fail-closed on invalid node ID or zero wallet.
        assert!(encode_bind_node_wallet_call("", wallet).is_err());
        assert!(encode_bind_node_wallet_call("bad node", wallet).is_err());
        assert!(encode_bind_node_wallet_call(&"x".repeat(129), wallet).is_err());
        assert!(encode_bind_node_wallet_call("bc250-home-01", [0u8; 20]).is_err());
    }

    #[test]
    fn settle_receipt_calldata_matches_foundry_cast_byte_for_byte() {
        let recipient =
            parse_nonzero_evm_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
        let receipt = PouiWorkReceipt::new_sealed(
            "bc250-home-01",
            "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
            WorkClass::NullspaceDeltaStep,
            hex::encode([0x11; 32]),
            hex::encode([0x22; 32]),
            hex::encode([0x33; 32]),
            57,
            1,
            hex::encode([0x44; 32]),
            true,
        )
        .unwrap();

        let calldata = encode_settle_receipt_call(&receipt, recipient, [0x55; 32]).unwrap();

        // Exact output of Foundry `cast calldata 'settleReceipt(...)'`.
        let expected = concat!(
            "3b9f9b4b",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "5555555555555555555555555555555555555555555555555555555555555555",
            "0000000000000000000000000000000000000000000000000000000000000180",
            "00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8",
            "00000000000000000000000000000000000000000000000000000000000001c0",
            "0000000000000000000000000000000000000000000000000000000000000003",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "3333333333333333333333333333333333333333333333333333333333333333",
            "0000000000000000000000000000000000000000000000000000000000000039",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "4444444444444444444444444444444444444444444444444444444444444444",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000d",
            "62633235302d686f6d652d303100000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000002a",
            "3078373039393739373063353138313264633361303130633764303162353065",
            "3064313764633739633800000000000000000000000000000000000000000000",
        );
        assert_eq!(hex::encode(&calldata), expected);

        // Fail-closed when EVM receipt wallet does not match recipient.
        let wrong_recipient =
            parse_nonzero_evm_address("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC").unwrap();
        assert!(encode_settle_receipt_call(&receipt, wrong_recipient, [0x55; 32]).is_err());
        assert!(encode_settle_receipt_call(&receipt, [0u8; 20], [0x55; 32]).is_err());
    }

    #[test]
    fn submit_contribution_calldata_and_digest_match_solidity_and_foundry_vectors() {
        let wallet_1 =
            parse_nonzero_evm_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
        let c_pos = OnchainSubspaceContribution {
            node_id: "bc250-home-01".to_string(),
            recipient: wallet_1,
            parent_epoch_id: 0,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0x00; 32],
            delta_sha256: [0x22; 32],
            expert_diff_count: 0,
            l2_norm_micro: 125_000,
            cosine_trust_bps: 8420,
            ortho_leak_ppm: 3,
            verifier_receipt_hash: [0x33; 32],
            pq_attestation_hash: [0x44; 32],
        };
        let digest_pos = c_pos.compute_digest();
        assert_eq!(
            hex::encode(digest_pos),
            "d8770d6efcaa5f66b84f1e06d65b1df1528f99f852ca968e53a5feb35d1b7b94"
        );
        let cd_pos = encode_submit_contribution_call(&c_pos, digest_pos).unwrap();
        let expected_pos = concat!(
            "049faa74",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "d8770d6efcaa5f66b84f1e06d65b1df1528f99f852ca968e53a5feb35d1b7b94",
            "0000000000000000000000000000000000000000000000000000000000000180",
            "00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000001e848",
            "00000000000000000000000000000000000000000000000000000000000020e4",
            "0000000000000000000000000000000000000000000000000000000000000003",
            "3333333333333333333333333333333333333333333333333333333333333333",
            "4444444444444444444444444444444444444444444444444444444444444444",
            "000000000000000000000000000000000000000000000000000000000000000d",
            "62633235302d686f6d652d303100000000000000000000000000000000000000",
        );
        assert_eq!(hex::encode(&cd_pos), expected_pos);

        // Negative `i16 cosine_trust_bps = -3500`: verify both SHA-256 two's-complement digest
        // AND 256-bit ABI sign-extension (`ffff...f254`).
        let wallet_2 =
            parse_nonzero_evm_address("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC").unwrap();
        let c_neg = OnchainSubspaceContribution {
            node_id: "byzantine-node-99".to_string(),
            recipient: wallet_2,
            parent_epoch_id: 7,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0xaa; 32],
            delta_sha256: [0xbb; 32],
            expert_diff_count: 0,
            l2_norm_micro: 250_000,
            cosine_trust_bps: -3500,
            ortho_leak_ppm: 10,
            verifier_receipt_hash: [0xcc; 32],
            pq_attestation_hash: [0xdd; 32],
        };
        let digest_neg = compute_onchain_contribution_digest(
            &c_neg.node_id,
            &c_neg.recipient,
            c_neg.parent_epoch_id,
            &c_neg.base_backbone_sha256,
            &c_neg.parent_delta_sha256,
            &c_neg.delta_sha256,
            c_neg.expert_diff_count,
            c_neg.l2_norm_micro,
            c_neg.cosine_trust_bps,
            c_neg.ortho_leak_ppm,
            &c_neg.verifier_receipt_hash,
            &c_neg.pq_attestation_hash,
        );
        assert_eq!(
            hex::encode(digest_neg),
            "78d0e2dcf633c1316fa5cb16172b31e1fcbd70e5203eac6cbe1390c6378d073a"
        );
        let cd_neg = encode_submit_contribution_call(&c_neg, digest_neg).unwrap();
        let expected_neg = concat!(
            "049faa74",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "78d0e2dcf633c1316fa5cb16172b31e1fcbd70e5203eac6cbe1390c6378d073a",
            "0000000000000000000000000000000000000000000000000000000000000180",
            "0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000003d090",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff254",
            "000000000000000000000000000000000000000000000000000000000000000a",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "0000000000000000000000000000000000000000000000000000000000000011",
            "62797a616e74696e652d6e6f64652d3939000000000000000000000000000000",
        );
        assert_eq!(hex::encode(&cd_neg), expected_neg);

        // Fail-closed on out-of-bounds cosine_trust_bps or zero recipient.
        let mut bad = c_pos.clone();
        bad.cosine_trust_bps = 10_001;
        assert!(encode_submit_contribution_call(&bad, [0u8; 32]).is_err());
        bad.cosine_trust_bps = -10_001;
        assert!(encode_submit_contribution_call(&bad, [0u8; 32]).is_err());
        bad.cosine_trust_bps = 500;
        bad.recipient = [0u8; 20];
        assert!(encode_submit_contribution_call(&bad, [0u8; 32]).is_err());
    }

    #[test]
    #[ignore]
    fn perf_bench_evo_chain_abi() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITERS: usize = 100_000;
        let wallet =
            parse_nonzero_evm_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
        let receipt = PouiWorkReceipt::new_sealed(
            "bc250-home-01",
            "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
            WorkClass::NullspaceDeltaStep,
            hex::encode([0x11; 32]),
            hex::encode([0x22; 32]),
            hex::encode([0x33; 32]),
            57,
            1,
            hex::encode([0x44; 32]),
            true,
        )
        .unwrap();
        let contrib = OnchainSubspaceContribution {
            node_id: "bc250-home-01".to_string(),
            recipient: wallet,
            parent_epoch_id: 7,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0xaa; 32],
            delta_sha256: [0xbb; 32],
            expert_diff_count: 2,
            l2_norm_micro: 125_000,
            cosine_trust_bps: 8420,
            ortho_leak_ppm: 3,
            verifier_receipt_hash: [0x33; 32],
            pq_attestation_hash: [0x44; 32],
        };
        let digest = contrib.compute_digest();

        // Warmup
        let b0 = encode_bind_node_wallet_call("bc250-home-01", wallet).unwrap();
        let s0 = encode_settle_receipt_call(&receipt, wallet, [0x55; 32]).unwrap();
        let c0 = encode_submit_contribution_call(&contrib, digest).unwrap();

        let t0 = Instant::now();
        for _ in 0..ITERS {
            let out =
                encode_bind_node_wallet_call(black_box("bc250-home-01"), black_box(wallet))
                    .unwrap();
            black_box(out);
        }
        let ns_bind = t0.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_bind = 1e9 / ns_bind;

        let t1 = Instant::now();
        for _ in 0..ITERS {
            let out = encode_settle_receipt_call(
                black_box(&receipt),
                black_box(wallet),
                black_box([0x55; 32]),
            )
            .unwrap();
            black_box(out);
        }
        let ns_settle = t1.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_settle = 1e9 / ns_settle;

        let t2 = Instant::now();
        for _ in 0..ITERS {
            let out =
                encode_submit_contribution_call(black_box(&contrib), black_box(digest)).unwrap();
            black_box(out);
        }
        let ns_submit = t2.elapsed().as_nanos() as f64 / ITERS as f64;
        let ops_submit = 1e9 / ns_submit;

        println!(
            "BENCH evo_chain::encode_bind_node_wallet_call   iters={ITERS}: {ns_bind:.1} ns/op ({ops_bind:.0} ops/s) len={}",
            b0.len()
        );
        println!(
            "BENCH evo_chain::encode_settle_receipt_call     iters={ITERS}: {ns_settle:.1} ns/op ({ops_settle:.0} ops/s) len={}",
            s0.len()
        );
        println!(
            "BENCH evo_chain::encode_submit_contribution_call iters={ITERS}: {ns_submit:.1} ns/op ({ops_submit:.0} ops/s) len={}",
            c0.len()
        );
    }
}
