// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! What a validator holds, and what it publishes.
//!
//! Independent keys for independent security domains — rotating a P2P identity
//! key NEVER rotates consensus voting authority, and vice versa:
//!
//! - **`identity.key` (ML-DSA-65)** is WHO. It names the validator (`NodeID`)
//!   and proves that name on every P2P link and block proposal. See [`crate::pq`].
//! - **`pq_consensus.key` (ML-DSA-65)** is WHAT IT SAID under post-quantum
//!   Quasar finality (version 4). A dedicated, independent FIPS 204 ML-DSA-65
//!   consensus signing key bound to `(chain_id, node_id)` by a chain-scoped
//!   ML-DSA-65 Proof-of-Possession (`LUX_QUASAR_COMMITTEE_POP_V3_MLDSA65`).
//! - **`consensus.key` (BLS12-381)** is the pre-upgrade historical consensus
//!   key (version 3). Retained strictly for pre-activation compatibility while
//!   production PQ activation is held; NEVER used once PQ finality activates.
//!
//! All keys are generated once with mode `0600` and kept on disk. NOTHING IS
//! DERIVED FROM A SHARED SEED.

use std::path::Path;
use std::sync::Arc;

use blst::min_pk::SecretKey;
use lux_consensus::pq::PqSigningKey;

use crate::engine::Committee;
use crate::pq::Identity;

/// The keys this validator holds.
pub struct Keys {
    /// P2P link & proposer identity key (`identity.key`, ML-DSA-65).
    pub identity: Identity,
    /// Independent post-quantum consensus voting key (`pq_consensus.key`, ML-DSA-65).
    pub pq_consensus: Arc<PqSigningKey>,
    /// Pre-upgrade historical BLS12-381 consensus key (`consensus.key`, v3 only).
    pub consensus: SecretKey,
}

impl Keys {
    /// Load the keys in `dir`, making any that are missing (mode `0600`).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
        let identity =
            Identity::open(dir.join("identity.key")).map_err(|e| format!("identity: {e}"))?;
        let pq_consensus = Arc::new(open_pq_consensus(&dir.join("pq_consensus.key"))?);
        let consensus = open_consensus(&dir.join("consensus.key"))?;
        Ok(Self { identity, pq_consensus, consensus })
    }

    /// The pre-upgrade committee line this validator publishes (historical
    /// 3-column LP-10603 format while production PQ activation is held).
    pub fn publish(&self, chain: &crate::vm::Id) -> String {
        let node = self.identity.node();
        let key = self.consensus.sk_to_pk().compress();
        let proof =
            lux_consensus::pop::sign_over(&self.consensus, &Committee::claim(chain, &node, &key));
        Committee::line(self.identity.public(), &key, &proof)
    }

    /// The pure Post-Quantum ML-DSA-65 committee line with **independent** P2P
    /// identity key and consensus key (`<identity_pk> <pq_consensus_pk> <pq_pop>`).
    /// Zero classical BLS12-381 material.
    pub fn publish_pq(&self, chain: &crate::vm::Id) -> String {
        let node = self.identity.node();
        let proof = self
            .pq_consensus
            .sign_pop(chain, &node)
            .expect("ML-DSA-65 chain-scoped PoP sign");
        Committee::pq_line(self.identity.public(), self.pq_consensus.public_key(), &proof)
    }

    /// The height-gated upgrade-transition committee line carrying both
    /// historical BLS12-381 credentials (for pre-upgrade replay) and the
    /// independent ML-DSA-65 consensus key (for post-upgrade PQ finality).
    pub fn publish_upgrade(&self, chain: &crate::vm::Id) -> String {
        let node = self.identity.node();
        let bls_pk = self.consensus.sk_to_pk().compress();
        let bls_pop =
            lux_consensus::pop::sign_over(&self.consensus, &Committee::claim(chain, &node, &bls_pk));
        let pq_pop = self
            .pq_consensus
            .sign_pop(chain, &node)
            .expect("ML-DSA-65 chain-scoped PoP sign");
        Committee::upgrade_line(
            self.identity.public(),
            &bls_pk,
            &bls_pop,
            self.pq_consensus.public_key(),
            &pq_pop,
        )
    }
}

/// Load an independent ML-DSA-65 consensus signing key, or generate one (mode 0600).
fn open_pq_consensus(path: &Path) -> Result<PqSigningKey, String> {
    match std::fs::read(path) {
        Ok(raw) => {
            let seed: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| format!("the PQ consensus key at {} is not a 32-byte seed", path.display()))?;
            Ok(PqSigningKey::from_seed_bytes(&seed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let fresh = PqSigningKey::generate()?;
            crate::pq::write_private(path, fresh.seed_bytes()).map_err(|e| e.to_string())?;
            Ok(fresh)
        }
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Load a legacy BLS signing key, or make one.
fn open_consensus(path: &Path) -> Result<SecretKey, String> {
    match std::fs::read(path) {
        Ok(raw) => SecretKey::from_bytes(&raw)
            .map_err(|e| format!("the consensus key at {} is not one: {e:?}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut material = [0u8; 32];
            fill(&mut material)?;
            let key = SecretKey::key_gen(&material, &[])
                .map_err(|e| format!("cannot make a consensus key: {e:?}"))?;
            crate::pq::write_private(path, &key.to_bytes()).map_err(|e| e.to_string())?;
            Ok(key)
        }
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn fill(out: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("no randomness: {e}"))?;
    f.read_exact(out).map_err(|e| format!("short read from /dev/urandom: {e}"))
}

#[cfg(test)]
mod tests {
    const TEST_CHAIN: crate::vm::Id = [9u8; 32];

    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("lux-keys-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn keys_are_made_once_and_kept_with_independent_pq_consensus_key() {
        let dir = scratch("kept");
        let first = Keys::open(&dir).expect("made");
        let second = Keys::open(&dir).expect("loaded");
        assert_eq!(first.identity.node(), second.identity.node());
        assert_eq!(first.consensus.to_bytes(), second.consensus.to_bytes());
        assert_eq!(first.pq_consensus.public_key(), second.pq_consensus.public_key());
        assert_ne!(
            first.identity.public(),
            first.pq_consensus.public_key(),
            "PQ consensus key MUST be independent from P2P identity key"
        );
        assert_eq!(first.publish(&TEST_CHAIN), second.publish(&TEST_CHAIN));
        assert_eq!(first.publish_pq(&TEST_CHAIN), second.publish_pq(&TEST_CHAIN));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_validators_are_two_validators() {
        let (a, b) = (scratch("a"), scratch("b"));
        let one = Keys::open(&a).expect("one");
        let two = Keys::open(&b).expect("two");
        assert_ne!(one.identity.node(), two.identity.node());
        assert_ne!(one.pq_consensus.public_key(), two.pq_consensus.public_key());
        assert_ne!(one.consensus.to_bytes(), two.consensus.to_bytes());
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn what_a_validator_publishes_is_a_committee_of_one() {
        let dir = scratch("publish");
        let keys = Keys::open(&dir).expect("made");
        let c = Committee::read(&keys.publish(&TEST_CHAIN), TEST_CHAIN)
            .expect("a published line is a committee line");
        assert_eq!(c.len(), 1);
        assert_eq!(c.seat(&keys.identity.node()), Some(0));
        c.set().expect("historical BLS PoP verifies");

        let pq_line = keys.publish_pq(&TEST_CHAIN);
        let pq_c = Committee::read(&pq_line, TEST_CHAIN).expect("pure PQ line parses");
        assert_eq!(pq_c.len(), 1);
        assert_eq!(pq_c.seat(&keys.identity.node()), Some(0));
        pq_c.pq_set().expect("independent ML-DSA-65 chain-scoped PoP verifies");
        assert!(
            Committee::read(&pq_line, [7u8; 32]).expect("parses").pq_set().is_err(),
            "chain-scoped ML-DSA-65 PoP must not verify on another chain"
        );

        let up_line = keys.publish_upgrade(&TEST_CHAIN);
        let up_c = Committee::read(&up_line, TEST_CHAIN).expect("upgrade line parses");
        up_c.set().expect("upgrade line keeps historical BLS set");
        up_c.pq_set().expect("upgrade line provides independent PQ ML-DSA-65 set");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_file_is_readable_by_nobody_else() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let _ = Keys::open(&dir).expect("made");
        let _ = crate::journal::Journal::open(dir.join("votes")).expect("journal");
        for name in ["identity.key", "pq_consensus.key", "consensus.key", "votes"] {
            let mode =
                std::fs::metadata(dir.join(name)).expect("the key exists").permissions().mode()
                    & 0o777;
            assert_eq!(mode, 0o600, "{name} is readable by someone else");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
