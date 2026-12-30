// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Explicit versioned BLS12-381 Proof-of-Possession (PoP) handling for
//! `hanzo-chain`, bringing full LP-10603 chain-scoped PoP parity with Go
//! (`lux.network/consensus/validator/pop`) and C++ (`lux-cpp/node/src/committee.cpp`)
//! without silently breaking existing mainnet registration domains.
//!
//! Three explicit wire formats exist across the Lux/Hanzo stack and MUST NEVER
//! be conflated silently:
//!
//! - [`PopVersion::V2Lp10603`]: LP-10603 chain-scoped committee entitlement:
//!   `chain_id(32) || node_id(20) || bls_pk_compressed(48)` (100 bytes).
//!   Matches `lux_node::engine::Committee::claim`, Go `pop.ChainMessage`, and
//!   C++ `lux::node::Committee::claim` byte-for-byte.
//! - [`PopVersion::V1NodeBound`]: legacy registration PoP (frozen by
//!   `lux.network/consensus` `vectors/pop.json`):
//!   `node_id(20) || bls_pk_compressed(48)` (68 bytes).
//! - [`PopVersion::LegacyPubkeyOnly`]: P-chain genesis `AddValidatorTx` PoP
//!   (`lux_node::luxd::proof_of_possession`):
//!   `bls_pk_compressed(48)` (48 bytes).
//!
//! All three sign under the IETF BLS12-381 `min_pk` PoP ciphersuite DST:
//! `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`.

use alloy_primitives::keccak256;
use blst::min_pk::SecretKey;
use lux_consensus::cert::NodeId;
use lux_consensus::pop::{self, PopError};
use lux_node::engine::Committee;
use lux_node::vm::Id;

/// Canonical BLS12-381 Proof-of-Possession DST (IETF draft-irtf-cfrg-bls-signature).
pub const POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Compressed BLS12-381 G1 public key width.
pub const KEY_LEN: usize = 48;

/// Compressed BLS12-381 G2 proof width.
pub const PROOF_LEN: usize = 96;

/// Explicit Proof-of-Possession preimage version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopVersion {
    /// Legacy P-chain genesis PoP: `bls_pk_compressed(48)` (48 bytes).
    LegacyPubkeyOnly,
    /// V1 node-bound registration PoP: `node_id(20) || bls_pk_compressed(48)` (68 bytes).
    V1NodeBound,
    /// LP-10603 chain-scoped committee PoP:
    /// `chain_id(32) || node_id(20) || bls_pk_compressed(48)` (100 bytes).
    V2Lp10603,
}

/// Explicit admission policy for Proof-of-Possession verification.
///
/// Production LP-10603 committees MUST use [`PopPolicy::StrictLp10603`].
/// [`PopPolicy::AllowV1Migration`] is an explicit, opt-in migration gate for
/// networks transitioning from V1 registration PoP to LP-10603 without
/// silently weakening strict verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopPolicy {
    /// Accept ONLY LP-10603 chain-scoped proofs (`chain(32) || node(20) || key(48)`).
    StrictLp10603,
    /// Try LP-10603 first; if and only if possession fails, accept V1 node-bound
    /// (`node(20) || key(48)`) and return [`PopVersion::V1NodeBound`] so the
    /// caller can audit/log legacy admissions explicitly.
    AllowV1Migration,
}

/// Derive the canonical 32-byte consensus chain ID for an EVM chain ID:
/// `keccak256("lux-evm:" || u64_be(evm_chain_id))`.
///
/// Matches C++ `lux::node::chain_id(uint64_t)` and Go `chainIDFromEth` byte-for-byte.
pub fn chain_id(evm_chain_id: u64) -> Id {
    let mut tag = [0u8; 16];
    tag[..8].copy_from_slice(b"lux-evm:");
    tag[8..].copy_from_slice(&evm_chain_id.to_be_bytes());
    keccak256(tag).0
}

/// Build the exact preimage bytes for `version`.
///
/// - [`PopVersion::V2Lp10603`] delegates directly to [`Committee::claim`] so
///   there is one definition of the LP-10603 wire format.
/// - [`PopVersion::V1NodeBound`] builds `node(20) || key(48)`.
/// - [`PopVersion::LegacyPubkeyOnly`] returns `key(48)`.
pub fn claim_bytes(
    version: PopVersion,
    chain: &Id,
    node: &NodeId,
    key: &[u8],
) -> Result<Vec<u8>, PopError> {
    if key.len() != KEY_LEN {
        return Err(PopError::Key);
    }
    Ok(match version {
        PopVersion::V2Lp10603 => Committee::claim(chain, node, key),
        PopVersion::V1NodeBound => {
            let mut msg = Vec::with_capacity(node.len() + key.len());
            msg.extend_from_slice(node);
            msg.extend_from_slice(key);
            msg
        }
        PopVersion::LegacyPubkeyOnly => key.to_vec(),
    })
}

/// Sign a Proof of Possession under an explicit [`PopVersion`].
pub fn sign(version: PopVersion, sk: &SecretKey, chain: &Id, node: &NodeId) -> [u8; PROOF_LEN] {
    let key = sk.sk_to_pk().compress();
    let msg = claim_bytes(version, chain, node, &key).expect("compressed G1 key is 48 bytes");
    pop::sign_over(sk, &msg)
        .try_into()
        .expect("compressed G2 proof is 96 bytes")
}

/// Verify a Proof of Possession under a single explicit [`PopVersion`].
///
/// Enforces canonical compressed G1 key encoding, canonical compressed G2 proof
/// encoding, subgroup membership, and non-identity BEFORE running the pairing.
pub fn verify(
    version: PopVersion,
    chain: &Id,
    node: &NodeId,
    key: &[u8],
    proof: &[u8],
) -> Result<(), PopError> {
    let msg = claim_bytes(version, chain, node, key)?;
    pop::verify_over(&msg, key, proof)
}

/// Verify a Proof of Possession under an explicit [`PopPolicy`], returning the
/// exact [`PopVersion`] that verified.
pub fn verify_with_policy(
    policy: PopPolicy,
    chain: &Id,
    node: &NodeId,
    key: &[u8],
    proof: &[u8],
) -> Result<PopVersion, PopError> {
    match verify(PopVersion::V2Lp10603, chain, node, key, proof) {
        Ok(()) => Ok(PopVersion::V2Lp10603),
        Err(PopError::Possession) if policy == PopPolicy::AllowV1Migration => {
            verify(PopVersion::V1NodeBound, chain, node, key, proof)?;
            Ok(PopVersion::V1NodeBound)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sk(seed: u8) -> SecretKey {
        SecretKey::key_gen(&[seed; 32], &[]).expect("bls key_gen")
    }

    #[test]
    fn lp10603_proof_is_chain_scoped_and_refuses_cross_chain_replay() {
        let sk = test_sk(0x11);
        let pk = sk.sk_to_pk().compress();
        let node = [0x22u8; 20];
        let mainnet = chain_id(36963);
        let testnet = chain_id(36962);

        let proof = sign(PopVersion::V2Lp10603, &sk, &mainnet, &node);
        assert_eq!(
            verify_with_policy(PopPolicy::StrictLp10603, &mainnet, &node, &pk, &proof),
            Ok(PopVersion::V2Lp10603)
        );
        assert_eq!(
            verify_with_policy(PopPolicy::StrictLp10603, &testnet, &node, &pk, &proof),
            Err(PopError::Possession),
            "LP-10603 proof for mainnet MUST be refused on testnet"
        );
        assert_eq!(
            verify(PopVersion::V1NodeBound, &mainnet, &node, &pk, &proof),
            Err(PopError::Possession),
            "LP-10603 proof MUST NOT verify as legacy V1"
        );
    }

    #[test]
    fn explicit_migration_policy_distinguishes_v1_from_v2() {
        let sk = test_sk(0x33);
        let pk = sk.sk_to_pk().compress();
        let node = [0x44u8; 20];
        let mainnet = chain_id(36963);

        let v1_proof = sign(PopVersion::V1NodeBound, &sk, &mainnet, &node);
        assert_eq!(
            verify_with_policy(PopPolicy::StrictLp10603, &mainnet, &node, &pk, &v1_proof),
            Err(PopError::Possession),
            "strict LP-10603 MUST refuse legacy V1 proof"
        );
        assert_eq!(
            verify_with_policy(PopPolicy::AllowV1Migration, &mainnet, &node, &pk, &v1_proof),
            Ok(PopVersion::V1NodeBound),
            "explicit migration policy accepts V1 and reports exact version"
        );
    }

    #[test]
    fn hanzo_spec_networks_have_distinct_consensus_chain_ids() {
        let m = chain_id(36963);
        let t = chain_id(36962);
        let d = chain_id(36964);
        assert_ne!(m, t);
        assert_ne!(m, d);
        assert_ne!(t, d);
    }
}
