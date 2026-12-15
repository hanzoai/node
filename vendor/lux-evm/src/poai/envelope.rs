// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! An A-chain attestation: the `luxfi/warp` envelope, read strictly, and
//! accepted only on its ML-DSA-65 cert-set lane.
//!
//! The wire is warp's ZAP profile: fixed-width big-endian integers, `u32`
//! length frames, a trim-canonical signer bitset, no trailing bytes. The
//! signed subject is `D = keccak256("LUX-WARP-ZAP-CORE-v1" || message)`, and
//! each lane signs `lane-DST || D`.
//!
//! Two lanes may carry an A-chain attestation. The Corona Ringtail
//! Module-LWE threshold lane is the O(1) one; this crate has no verifier for
//! it and so refuses an envelope that carries it — it fails closed, it never
//! falls through to the weaker lane. The ML-DSA-65 cert set is the O(n)
//! lane: at least `threshold` distinct pinned attesters, indices strictly
//! increasing. The classical BLS beam lane is parsed and ignored; it is never
//! enough.

use alloy_primitives::keccak256;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, VerifyingKey,
};

/// `MaxMessageSize`: 256 KiB.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// `MaxEnvelopeSize`: four messages.
pub const MAX_ENVELOPE: usize = 4 * MAX_MESSAGE;
/// The generic message hash-profile tag every attestation is under.
pub const HASH_SUITE: &str = "Pulsar-SHA3";
/// ML-DSA-65 public key length.
pub const PK65: usize = 1952;
/// ML-DSA-65 signature length.
pub const SIG65: usize = 3309;
/// One cert-set entry: `u16` signer index, then the signature.
pub const CERT_ENTRY: usize = 2 + SIG65;

const MAGIC: [u8; 5] = *b"LWZP\x01";
const KIND_ENVELOPE: u8 = 0x02;
const KIND_MESSAGE: u8 = 0x01;
const DST_CORE: &[u8] = b"LUX-WARP-ZAP-CORE-v1";
const DST_MLDSA: &[u8] = b"LUX-WARP-ZAP-MLDSA-v1";

/// Why an envelope was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Does not parse, is the wrong source, or its evidence does not verify.
    Bad,
    /// Carries no post-quantum lane this chain accepts.
    NotStrictPq,
}

/// What the chain pinned in its config: the only A-chain it listens to.
#[derive(Clone, Debug)]
pub struct Pin {
    pub network_id: u32,
    pub a_chain: [u8; 32],
    pub generation: u64,
    /// Whether a Corona group key is pinned. This crate cannot verify the
    /// lane, so an envelope that carries it is refused either way.
    pub corona_key_era: u64,
    pub attesters: Vec<Vec<u8>>,
    pub threshold: u32,
}

/// The signed subject of a warp message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub network_id: u32,
    pub source_chain: [u8; 32],
    pub nebula_root: [u8; 32],
    pub key_era: u64,
    pub generation: u64,
    pub hash_suite: String,
    pub payload: Vec<u8>,
}

impl Message {
    /// The canonical c14n bytes: the lane subject and the digest preimage.
    pub fn marshal(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(
            1 + 4 + 32 + 32 + 8 + 8 + 4 + self.hash_suite.len() + 4 + self.payload.len(),
        );
        o.push(KIND_MESSAGE);
        o.extend_from_slice(&self.network_id.to_be_bytes());
        o.extend_from_slice(&self.source_chain);
        o.extend_from_slice(&self.nebula_root);
        o.extend_from_slice(&self.key_era.to_be_bytes());
        o.extend_from_slice(&self.generation.to_be_bytes());
        frame(&mut o, self.hash_suite.as_bytes());
        frame(&mut o, &self.payload);
        o
    }

    /// `D`, the warp message id.
    pub fn id(&self) -> [u8; 32] {
        let mut pre = DST_CORE.to_vec();
        pre.extend_from_slice(&self.marshal());
        keccak256(&pre).0
    }

    fn suite(&self) -> &str {
        if self.hash_suite.is_empty() {
            HASH_SUITE
        } else {
            &self.hash_suite
        }
    }
}

fn frame(o: &mut Vec<u8>, b: &[u8]) {
    o.extend_from_slice(&(b.len() as u32).to_be_bytes());
    o.extend_from_slice(b);
}

/// A decoded envelope. The beam lane is checked for canonical form and kept
/// only so the wire round-trips.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub message: Message,
    pub beam_signers: Vec<u8>,
    pub beam_sig: [u8; 96],
    pub corona_sig: Vec<u8>,
    pub mldsa_cert_set: Vec<u8>,
}

struct Reader<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .o
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or(Error::Bad)?;
        let s = &self.b[self.o..end];
        self.o = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// A `u32`-framed field. The declared length is checked against what is
    /// left before anything is allocated.
    fn var(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

impl Envelope {
    /// `ParseEnvelope`: strict, canonical, nothing trailing.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.is_empty() || b.len() > MAX_ENVELOPE {
            return Err(Error::Bad);
        }
        let mut r = Reader { b, o: 0 };
        if r.take(5)? != MAGIC || r.u8()? != KIND_ENVELOPE {
            return Err(Error::Bad);
        }
        if r.u8()? != KIND_MESSAGE {
            return Err(Error::Bad);
        }
        let message = Message {
            network_id: r.u32()?,
            source_chain: r.fixed()?,
            nebula_root: r.fixed()?,
            key_era: r.u64()?,
            generation: r.u64()?,
            hash_suite: String::from_utf8_lossy(&r.var()?).into_owned(),
            payload: r.var()?,
        };
        let beam_signers = r.var()?;
        if beam_signers.last() == Some(&0) {
            return Err(Error::Bad);
        }
        let e = Self {
            message,
            beam_signers,
            beam_sig: r.fixed()?,
            corona_sig: r.var()?,
            mldsa_cert_set: r.var()?,
        };
        if r.o != b.len() || e.message.marshal().len() > MAX_MESSAGE {
            return Err(Error::Bad);
        }
        if e.corona_sig.len() + e.mldsa_cert_set.len() > MAX_ENVELOPE {
            return Err(Error::Bad);
        }
        Ok(e)
    }

    /// The canonical wire bytes. Used to build envelopes in tests and vectors.
    pub fn marshal(&self) -> Vec<u8> {
        let mut o = MAGIC.to_vec();
        o.push(KIND_ENVELOPE);
        o.extend_from_slice(&self.message.marshal());
        frame(&mut o, &self.beam_signers);
        o.extend_from_slice(&self.beam_sig);
        frame(&mut o, &self.corona_sig);
        frame(&mut o, &self.mldsa_cert_set);
        o
    }

    fn open(&self, pin: &Pin) -> Result<(), Error> {
        let m = &self.message;
        if m.network_id != pin.network_id
            || m.source_chain != pin.a_chain
            || m.generation != pin.generation
            || m.suite() != HASH_SUITE
        {
            return Err(Error::Bad);
        }
        if !self.corona_sig.is_empty() {
            // A Corona lane decides alone; with no verifier for it, nothing
            // here may stand in for it.
            return Err(Error::Bad);
        }
        if self.mldsa_cert_set.is_empty() {
            return Err(Error::NotStrictPq);
        }
        verify_cert_set(&self.mldsa_cert_set, &m.id(), pin)
    }
}

/// The bytes an attester signs: the lane tag, then `D`.
pub fn signing_bytes(d: &[u8; 32]) -> Vec<u8> {
    let mut v = DST_MLDSA.to_vec();
    v.extend_from_slice(d);
    v
}

fn verify_cert_set(set: &[u8], d: &[u8; 32], pin: &Pin) -> Result<(), Error> {
    if pin.attesters.is_empty()
        || set.is_empty()
        || !set.len().is_multiple_of(CERT_ENTRY)
        || set.len() / CERT_ENTRY > pin.attesters.len()
    {
        return Err(Error::Bad);
    }
    let msg = signing_bytes(d);
    let (mut next, mut n) = (0usize, 0u32);
    #[allow(clippy::chunks_exact_to_as_chunks)] // the entry size is a runtime-checked divisor above
    for entry in set.chunks_exact(CERT_ENTRY) {
        let i = usize::from(u16::from_be_bytes([entry[0], entry[1]]));
        // Strictly increasing: no signer is counted twice.
        if i < next || i >= pin.attesters.len() {
            return Err(Error::Bad);
        }
        next = i + 1;
        if !verify_mldsa(&pin.attesters[i], &msg, &entry[2..]) {
            return Err(Error::Bad);
        }
        n += 1;
    }
    if n < pin.threshold {
        return Err(Error::Bad);
    }
    Ok(())
}

/// Open an envelope: its payload, only if it is a genuine post-quantum
/// attestation by the pinned A-chain.
pub fn open(envelope: &[u8], pin: &Pin) -> Result<Vec<u8>, Error> {
    let e = Envelope::parse(envelope)?;
    e.open(pin)?;
    Ok(e.message.payload)
}

/// FIPS 204 ML-DSA verification with an empty context, for the three
/// parameter sets, chosen by public-key length as the Go side does.
pub fn verify_mldsa(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    macro_rules! go {
        ($p:ty) => {{
            let Ok(pk) = EncodedVerifyingKey::<$p>::try_from(pubkey) else {
                return false;
            };
            let Ok(sg) = EncodedSignature::<$p>::try_from(sig) else {
                return false;
            };
            let Some(sg) = Signature::<$p>::decode(&sg) else {
                return false;
            };
            VerifyingKey::<$p>::decode(&pk).verify_with_context(msg, &[], &sg)
        }};
    }
    match pubkey.len() {
        1312 => go!(MlDsa44),
        PK65 => go!(MlDsa65),
        2592 => go!(MlDsa87),
        _ => false,
    }
}

#[cfg(test)]
mod size_tests {
    use super::super::value::{quorum, MAX_ATTESTERS, MLDSA65_PK};

    /// The transaction cap a rotation must fit under.
    const TRANSACTION_MAX: usize = 131_072;

    /// The largest `applyAttesters` envelope: a 31-key handoff and the quorum
    /// that must sign it. The envelope framing (magic, c14n message header, hash
    /// suite, section lengths) is about 200 bytes; 512 is allowed for it.
    #[test]
    fn the_worst_handoff_envelope_fits_the_transaction_cap() {
        let payload = 35 + MAX_ATTESTERS * MLDSA65_PK;
        assert_eq!(payload, 60_547);
        let quorum_sigs = quorum(MAX_ATTESTERS) as usize * (2 + 3309);
        let framing = 512;
        assert!(
            payload + quorum_sigs + framing <= TRANSACTION_MAX,
            "{}",
            payload + quorum_sigs
        );
    }
}
