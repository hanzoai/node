// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Native EIP-2718 Post-Quantum EVM Transaction Type (`0x50` = `'P'`).
//!
//! Canonical specification note (LP/HIP alignment):
//! - `HIP-0085` defines the 48-byte cSHAKE256 `AccountID` and the 20-byte
//!   EVM-compatibility address `Keccak-256(mldsa_pubkey)[12:32]` for ML-DSA-65.
//! - `HIP-0086` / `LP-4965` define `TxAuthEnvelope` for consensus-level strict-PQ
//!   signing over TupleHash256.
//! - `LP-1200` (C-Chain EVM Specification) does not yet reserve an EIP-2718 wire
//!   type byte for native PQ EVM transactions; this module defines type byte
//!   `0x50` (`'P'`) as the canonical native PQ EVM transaction envelope.
//!
//! ## Wire Format (EIP-2718)
//!
//! ```text
//! envelope     = 0x50 || rlp([
//!     chain_id,
//!     nonce,
//!     max_priority_fee_per_gas,
//!     max_fee_per_gas,
//!     gas_limit,
//!     to,            // empty bytes for contract creation, 20 bytes for call
//!     value,
//!     data,
//!     access_list,
//!     sig_scheme,    // u8: 1 = ML-DSA-65, 2 = ML-DSA-87, 3 = SLH-DSA-SHA2-128s
//!     public_key,
//!     signature,
//! ])
//! ```
//!
//! ## Signing Hash & Verification
//!
//! ```text
//! signing_hash = keccak256(0x50 || rlp([
//!     chain_id,
//!     nonce,
//!     max_priority_fee_per_gas,
//!     max_fee_per_gas,
//!     gas_limit,
//!     to,
//!     value,
//!     data,
//!     access_list,
//!     sig_scheme,
//!     public_key,
//! ]))
//! ```
//!
//! - `sig_scheme = 1` (**ML-DSA-65**) and `sig_scheme = 2` (**ML-DSA-87**):
//!   verified with unmodified FIPS 204 `ML-DSA.Verify` over `signing_hash` under
//!   explicit FIPS 204 §5.3 domain separation context [`PQ_TX_CONTEXT`]
//!   (`b"lux-evm-pq-tx-v1"`).
//! - `sig_scheme = 3` (**SLH-DSA-SHA2-128s**): verified with unmodified FIPS 205
//!   `SLH-DSA.Verify` (`slh_verify`) over `signing_hash` under the same explicit
//!   FIPS 205 §10.2 context string [`PQ_TX_CONTEXT`] (`b"lux-evm-pq-tx-v1"`).
//!
//! ## Sender Address Derivation
//!
//! Deterministic 20-byte Ethereum address with zero secp256k1 involvement:
//!
//! - **ML-DSA-65 (`0x01`)** — exact `HIP-0085` compatibility projection:
//!   `sender = keccak256(public_key)[12..32]`
//! - **ML-DSA-87 (`0x02`)** — scheme-domain-separated:
//!   `sender = keccak256(0x02 || public_key)[12..32]`
//! - **SLH-DSA-SHA2-128s (`0x03`)** — scheme-domain-separated:
//!   `sender = keccak256(0x03 || public_key)[12..32]`
//!
//! Every scheme has a distinct preimage length (1952 vs 2593 vs 33 bytes) and
//! non-ML-DSA-65 schemes carry their explicit 1-byte scheme domain prefix, so
//! public keys across schemes can never collide on an address while ML-DSA-65
//! remains 100% compatible with `HIP-0085`.

use alloy_consensus::transaction::SignerRecoverable as _;
use alloy_consensus::{ReceiptEnvelope, ReceiptWithBloom, Transaction as _, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_eips::eip2930::AccessList;
use alloy_eips::Typed2718 as _;
use alloy_primitives::{keccak256, Address, Bloom, Bytes, Log, TxKind, B256, U256};
use alloy_rlp::{BufMut, Decodable, Encodable, Header as RlpHeader};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, MlDsa87,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use slh_dsa::{
    Sha2_128s, Signature as SlhDsaSignature, SigningKey as SlhDsaSigningKey,
    VerifyingKey as SlhDsaVerifyingKey,
};

/// Re-export FIPS 205 `slh_dsa` types used for signing/verifying `0x50` transactions.
pub use slh_dsa;

/// EIP-2718 transaction type byte for native Post-Quantum EVM transactions (`'P'`).
pub const PQ_TX_TYPE: u8 = 0x50;

/// FIPS 204 §5.3 / FIPS 205 §10.2 domain separation context for native PQ EVM transactions.
pub const PQ_TX_CONTEXT: &[u8] = b"lux-evm-pq-tx-v1";

/// Canonical error message returned when a classical secp256k1 transaction is
/// submitted or executed at/after `pqOnlyTimestamp`.
pub const CLASSICAL_DISABLED_ERR: &str =
    "classical ECDSA transactions disabled after pqOnlyTimestamp; use PQ typed transaction";

/// Post-quantum signature scheme identifier carried inside a `0x50` transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PqSigScheme {
    /// NIST FIPS 204 ML-DSA-65 (Security Category 3): 1952-byte pk, 3309-byte sig.
    MlDsa65 = 1,
    /// NIST FIPS 204 ML-DSA-87 (Security Category 5): 2592-byte pk, 4627-byte sig.
    MlDsa87 = 2,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s (Security Category 1): 32-byte pk, 7856-byte sig.
    SlhDsaSha2_128s = 3,
}

impl PqSigScheme {
    /// Decode a scheme identifier from its single wire byte.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::MlDsa65),
            2 => Some(Self::MlDsa87),
            3 => Some(Self::SlhDsaSha2_128s),
            _ => None,
        }
    }

    /// Exact byte length of an encoded public key for this scheme.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::SlhDsaSha2_128s => 32,
        }
    }

    /// Exact byte length of an encoded signature for this scheme.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::SlhDsaSha2_128s => 7856,
        }
    }
}

/// Errors produced when decoding or verifying a native PQ or classical transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqTxError {
    /// Malformed RLP or EIP-2718 framing.
    Decode(String),
    /// Unknown `sig_scheme` byte.
    UnknownScheme(u8),
    /// Public key length does not match the declared scheme.
    InvalidPublicKeyLength {
        scheme: PqSigScheme,
        expected: usize,
        got: usize,
    },
    /// Signature length does not match the declared scheme.
    InvalidSignatureLength {
        scheme: PqSigScheme,
        expected: usize,
        got: usize,
    },
    /// Cryptographic signature verification failed.
    InvalidSignature,
}

impl core::fmt::Display for PqTxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decode(why) => write!(f, "{why}"),
            Self::UnknownScheme(id) => write!(f, "unknown PQ signature scheme: {id}"),
            Self::InvalidPublicKeyLength {
                scheme,
                expected,
                got,
            } => write!(
                f,
                "invalid public key length for {scheme:?}: expected {expected} bytes, got {got}"
            ),
            Self::InvalidSignatureLength {
                scheme,
                expected,
                got,
            } => write!(
                f,
                "invalid signature length for {scheme:?}: expected {expected} bytes, got {got}"
            ),
            Self::InvalidSignature => write!(f, "PQ signature verification failed"),
        }
    }
}

impl std::error::Error for PqTxError {}

/// Derive the deterministic 20-byte Ethereum address for a PQ public key.
///
/// - `PqSigScheme::MlDsa65`: `keccak256(public_key)[12..32]` (HIP-0085 exact).
/// - `PqSigScheme::MlDsa87`: `keccak256(0x02 || public_key)[12..32]`.
/// - `PqSigScheme::SlhDsaSha2_128s`: `keccak256(0x03 || public_key)[12..32]`.
pub fn derive_pq_address(sig_scheme: PqSigScheme, public_key: &[u8]) -> Address {
    let digest = match sig_scheme {
        PqSigScheme::MlDsa65 => keccak256(public_key),
        PqSigScheme::MlDsa87 | PqSigScheme::SlhDsaSha2_128s => {
            let mut preimage = Vec::with_capacity(1 + public_key.len());
            preimage.push(sig_scheme as u8);
            preimage.extend_from_slice(public_key);
            keccak256(&preimage)
        }
    };
    Address::from_slice(&digest[12..])
}

/// Unsigned EIP-2718 `0x50` Post-Quantum transaction payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxPq {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Option<Address>,
    pub value: U256,
    pub data: Bytes,
    pub access_list: AccessList,
    pub sig_scheme: PqSigScheme,
    pub public_key: Bytes,
}

impl TxPq {
    /// Target kind (`Create` if `to` is `None`, `Call(addr)` if `Some(addr)`).
    pub const fn kind(&self) -> TxKind {
        match self.to {
            Some(addr) => TxKind::Call(addr),
            None => TxKind::Create,
        }
    }

    /// Deterministic 20-byte sender address derived from `(sig_scheme, public_key)`.
    pub fn sender_address(&self) -> Address {
        derive_pq_address(self.sig_scheme, &self.public_key)
    }

    /// Signing hash:
    /// `keccak256(0x50 || rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
    /// gas_limit, to, value, data, access_list, sig_scheme, public_key]))`.
    pub fn signing_hash(&self) -> B256 {
        let payload_len = self.unsigned_fields_len();
        let header = RlpHeader {
            list: true,
            payload_length: payload_len,
        };
        let mut buf = Vec::with_capacity(1 + header.length() + payload_len);
        buf.push(PQ_TX_TYPE);
        header.encode(&mut buf);
        self.encode_unsigned_fields(&mut buf);
        keccak256(&buf)
    }

    /// Attach a raw signature and compute the immutable transaction hash.
    pub fn into_signed(self, signature: Bytes) -> SignedPqTx {
        SignedPqTx::new(self, signature)
    }

    /// Deterministically sign this transaction with a FIPS 204 ML-DSA-65 key.
    ///
    /// Sets `sig_scheme = PqSigScheme::MlDsa65` and `public_key` from `sk`
    /// before computing the signing hash so the signed payload is always
    /// self-consistent.
    pub fn sign_mldsa65(mut self, sk: &MlDsaSigningKey<MlDsa65>) -> SignedPqTx {
        let vk_bytes = sk.verifying_key().encode();
        self.sig_scheme = PqSigScheme::MlDsa65;
        self.public_key = Bytes::copy_from_slice(vk_bytes.as_slice());
        let hash = self.signing_hash();
        let sig = sk
            .expanded_key()
            .sign_deterministic(hash.as_slice(), PQ_TX_CONTEXT)
            .expect("PQ_TX_CONTEXT is <= 255 bytes");
        let sig_bytes = sig.encode();
        SignedPqTx::new(self, Bytes::copy_from_slice(sig_bytes.as_slice()))
    }

    /// Deterministically sign this transaction with a FIPS 204 ML-DSA-87 key.
    ///
    /// Sets `sig_scheme = PqSigScheme::MlDsa87` and `public_key` from `sk`
    /// before computing the signing hash.
    pub fn sign_mldsa87(mut self, sk: &MlDsaSigningKey<MlDsa87>) -> SignedPqTx {
        let vk_bytes = sk.verifying_key().encode();
        self.sig_scheme = PqSigScheme::MlDsa87;
        self.public_key = Bytes::copy_from_slice(vk_bytes.as_slice());
        let hash = self.signing_hash();
        let sig = sk
            .expanded_key()
            .sign_deterministic(hash.as_slice(), PQ_TX_CONTEXT)
            .expect("PQ_TX_CONTEXT is <= 255 bytes");
        let sig_bytes = sig.encode();
        SignedPqTx::new(self, Bytes::copy_from_slice(sig_bytes.as_slice()))
    }

    /// Deterministically sign this transaction with a FIPS 205 SLH-DSA-SHA2-128s key.
    ///
    /// Sets `sig_scheme = PqSigScheme::SlhDsaSha2_128s` and `public_key` from `sk`
    /// before computing the signing hash.
    pub fn sign_slhdsa_sha2_128s(mut self, sk: &SlhDsaSigningKey<Sha2_128s>) -> SignedPqTx {
        let vk_bytes = sk.as_ref().to_bytes();
        self.sig_scheme = PqSigScheme::SlhDsaSha2_128s;
        self.public_key = Bytes::copy_from_slice(vk_bytes.as_slice());
        let hash = self.signing_hash();
        let sig = sk
            .try_sign_with_context(hash.as_slice(), PQ_TX_CONTEXT, None)
            .expect("PQ_TX_CONTEXT is <= 255 bytes");
        let sig_bytes = sig.to_bytes();
        SignedPqTx::new(self, Bytes::copy_from_slice(sig_bytes.as_slice()))
    }

    fn unsigned_fields_len(&self) -> usize {
        self.chain_id.length()
            + self.nonce.length()
            + self.max_priority_fee_per_gas.length()
            + self.max_fee_per_gas.length()
            + self.gas_limit.length()
            + self.kind().length()
            + self.value.length()
            + self.data.length()
            + self.access_list.length()
            + (self.sig_scheme as u8).length()
            + self.public_key.length()
    }

    fn encode_unsigned_fields(&self, out: &mut dyn BufMut) {
        self.chain_id.encode(out);
        self.nonce.encode(out);
        self.max_priority_fee_per_gas.encode(out);
        self.max_fee_per_gas.encode(out);
        self.gas_limit.encode(out);
        self.kind().encode(out);
        self.value.encode(out);
        self.data.encode(out);
        self.access_list.encode(out);
        (self.sig_scheme as u8).encode(out);
        self.public_key.encode(out);
    }
}

/// Signed EIP-2718 `0x50` Post-Quantum transaction with precomputed tx hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPqTx {
    tx: TxPq,
    signature: Bytes,
    hash: B256,
}

impl SignedPqTx {
    /// Construct a signed PQ transaction and compute its EIP-2718 transaction hash.
    pub fn new(tx: TxPq, signature: Bytes) -> Self {
        let hash = Self::compute_hash(&tx, &signature);
        Self {
            tx,
            signature,
            hash,
        }
    }

    fn compute_hash(tx: &TxPq, signature: &Bytes) -> B256 {
        let encoded = Self::encode_2718_parts(tx, signature);
        keccak256(&encoded)
    }

    fn encode_2718_parts(tx: &TxPq, signature: &Bytes) -> Vec<u8> {
        let payload_len = tx.unsigned_fields_len() + signature.length();
        let header = RlpHeader {
            list: true,
            payload_length: payload_len,
        };
        let mut out = Vec::with_capacity(1 + header.length() + payload_len);
        out.push(PQ_TX_TYPE);
        header.encode(&mut out);
        tx.encode_unsigned_fields(&mut out);
        signature.encode(&mut out);
        out
    }

    /// Underlying unsigned transaction fields.
    pub const fn tx(&self) -> &TxPq {
        &self.tx
    }

    /// Raw post-quantum signature bytes.
    pub const fn signature(&self) -> &Bytes {
        &self.signature
    }

    /// EIP-2718 transaction hash: `keccak256(0x50 || rlp_payload)`.
    pub const fn tx_hash(&self) -> &B256 {
        &self.hash
    }

    /// Encode as EIP-2718 bytes: `0x50 || rlp([...])`.
    pub fn encoded_2718(&self) -> Vec<u8> {
        Self::encode_2718_parts(&self.tx, &self.signature)
    }

    /// Effective gas price under EIP-1559 fee-market rules.
    pub fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match base_fee {
            Some(base) => self
                .tx
                .max_fee_per_gas
                .min(u128::from(base).saturating_add(self.tx.max_priority_fee_per_gas)),
            None => self.tx.max_fee_per_gas,
        }
    }

    /// Effective priority fee (tip) above `base_fee`, or `None` if `max_fee_per_gas < base_fee`.
    pub fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        let surplus = self.tx.max_fee_per_gas.checked_sub(u128::from(base_fee))?;
        Some(self.tx.max_priority_fee_per_gas.min(surplus))
    }

    /// Verify the post-quantum signature and return the deterministically derived sender address.
    pub fn verify_and_recover(&self) -> Result<Address, PqTxError> {
        let scheme = self.tx.sig_scheme;
        let expected_pk = scheme.public_key_len();
        if self.tx.public_key.len() != expected_pk {
            return Err(PqTxError::InvalidPublicKeyLength {
                scheme,
                expected: expected_pk,
                got: self.tx.public_key.len(),
            });
        }
        let expected_sig = scheme.signature_len();
        if self.signature.len() != expected_sig {
            return Err(PqTxError::InvalidSignatureLength {
                scheme,
                expected: expected_sig,
                got: self.signature.len(),
            });
        }

        let msg = self.tx.signing_hash();
        let ok = match scheme {
            PqSigScheme::MlDsa65 => {
                verify_mldsa::<MlDsa65>(&self.tx.public_key, msg.as_slice(), &self.signature)
            }
            PqSigScheme::MlDsa87 => {
                verify_mldsa::<MlDsa87>(&self.tx.public_key, msg.as_slice(), &self.signature)
            }
            PqSigScheme::SlhDsaSha2_128s => {
                verify_slhdsa_sha2_128s(&self.tx.public_key, msg.as_slice(), &self.signature)
            }
        };
        if !ok {
            return Err(PqTxError::InvalidSignature);
        }
        Ok(self.tx.sender_address())
    }

    /// Decode the RLP payload after the `0x50` type byte.
    pub fn decode_2718_payload(buf: &mut &[u8]) -> Result<Self, PqTxError> {
        let header = RlpHeader::decode(buf).map_err(|e| PqTxError::Decode(e.to_string()))?;
        if !header.list {
            return Err(PqTxError::Decode("PQ tx payload is not an RLP list".into()));
        }
        if buf.len() < header.payload_length {
            return Err(PqTxError::Decode("PQ tx payload truncated".into()));
        }
        let (mut payload, rest) = buf.split_at(header.payload_length);
        *buf = rest;

        let chain_id = u64::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let nonce = u64::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let max_priority_fee_per_gas =
            u128::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let max_fee_per_gas =
            u128::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let gas_limit = u64::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let kind = TxKind::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let value = U256::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let data = Bytes::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let access_list =
            AccessList::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let scheme_byte = u8::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let sig_scheme =
            PqSigScheme::from_u8(scheme_byte).ok_or(PqTxError::UnknownScheme(scheme_byte))?;
        let public_key =
            Bytes::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;
        let signature =
            Bytes::decode(&mut payload).map_err(|e| PqTxError::Decode(e.to_string()))?;

        if !payload.is_empty() {
            return Err(PqTxError::Decode("trailing bytes inside PQ tx list".into()));
        }

        let tx = TxPq {
            chain_id,
            nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to: kind.into_to(),
            value,
            data,
            access_list,
            sig_scheme,
            public_key,
        };
        Ok(Self::new(tx, signature))
    }
}

fn verify_mldsa<P: ml_dsa::MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(sig) = MlDsaSignature::<P>::decode(&sig) else {
        return false;
    };
    MlDsaVerifyingKey::<P>::decode(&pk).verify_with_context(message, PQ_TX_CONTEXT, &sig)
}

fn verify_slhdsa_sha2_128s(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = SlhDsaVerifyingKey::<Sha2_128s>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = SlhDsaSignature::<Sha2_128s>::try_from(signature) else {
        return false;
    };
    vk.try_verify_with_context(message, PQ_TX_CONTEXT, &sig)
        .is_ok()
}

/// Unified Lux EVM transaction envelope supporting both classical Ethereum
/// EIP-2718 transactions (for historical replay and pre-cutoff traffic) and
/// native Post-Quantum EIP-2718 `0x50` transactions (ML-DSA-65, ML-DSA-87,
/// SLH-DSA-SHA2-128s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LuxTx {
    /// Classical Ethereum transaction (Legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702).
    Ethereum(TxEnvelope),
    /// Native Post-Quantum EIP-2718 transaction (type `0x50`).
    Pq(SignedPqTx),
}

impl From<TxEnvelope> for LuxTx {
    fn from(tx: TxEnvelope) -> Self {
        Self::Ethereum(tx)
    }
}

impl From<SignedPqTx> for LuxTx {
    fn from(tx: SignedPqTx) -> Self {
        Self::Pq(tx)
    }
}

impl LuxTx {
    /// Whether this transaction is a native Post-Quantum `0x50` transaction.
    pub const fn is_pq(&self) -> bool {
        matches!(self, Self::Pq(_))
    }

    /// Whether this transaction uses classical secp256k1 authentication.
    pub const fn is_classical(&self) -> bool {
        matches!(self, Self::Ethereum(_))
    }

    /// EIP-2718 transaction type byte (`0x00` legacy .. `0x04` EIP-7702, `0x50` PQ).
    pub fn tx_type_byte(&self) -> u8 {
        match self {
            Self::Ethereum(tx) => tx.ty(),
            Self::Pq(_) => PQ_TX_TYPE,
        }
    }

    /// Transaction hash (`keccak256(encoded_2718)`).
    pub fn tx_hash(&self) -> &B256 {
        match self {
            Self::Ethereum(tx) => tx.tx_hash(),
            Self::Pq(tx) => tx.tx_hash(),
        }
    }

    /// Recover/verify the sender address.
    ///
    /// - Classical Ethereum txs recover via secp256k1 `ecrecover`.
    /// - Native PQ txs verify FIPS 204 ML-DSA-65 / ML-DSA-87 or FIPS 205
    ///   SLH-DSA-SHA2-128s and derive the 20-byte sender address via
    ///   [`derive_pq_address`].
    pub fn recover_signer(&self) -> Result<Address, PqTxError> {
        match self {
            Self::Ethereum(tx) => tx
                .recover_signer()
                .map_err(|e| PqTxError::Decode(e.to_string())),
            Self::Pq(tx) => tx.verify_and_recover(),
        }
    }

    /// Encode in EIP-2718 wire/trie format.
    ///
    /// For classical Ethereum transactions this delegates directly to
    /// `TxEnvelope::encoded_2718()`, preserving 100% byte-for-byte parity.
    pub fn encoded_2718(&self) -> Vec<u8> {
        match self {
            Self::Ethereum(tx) => tx.encoded_2718(),
            Self::Pq(tx) => tx.encoded_2718(),
        }
    }

    /// Decode an EIP-2718 transaction off the wire (`eth_sendRawTransaction`).
    pub fn decode_2718(buf: &mut &[u8]) -> Result<Self, PqTxError> {
        let Some(&first) = buf.first() else {
            return Err(PqTxError::Decode("empty transaction".into()));
        };
        if first == PQ_TX_TYPE {
            *buf = &buf[1..];
            let signed = SignedPqTx::decode_2718_payload(buf)?;
            if !buf.is_empty() {
                return Err(PqTxError::Decode("trailing bytes after PQ transaction".into()));
            }
            Ok(Self::Pq(signed))
        } else {
            TxEnvelope::decode_2718(buf)
                .map(Self::Ethereum)
                .map_err(|e| PqTxError::Decode(e.to_string()))
        }
    }

    pub fn chain_id(&self) -> Option<u64> {
        match self {
            Self::Ethereum(tx) => tx.chain_id(),
            Self::Pq(tx) => Some(tx.tx().chain_id),
        }
    }

    pub fn nonce(&self) -> u64 {
        match self {
            Self::Ethereum(tx) => tx.nonce(),
            Self::Pq(tx) => tx.tx().nonce,
        }
    }

    pub fn gas_limit(&self) -> u64 {
        match self {
            Self::Ethereum(tx) => tx.gas_limit(),
            Self::Pq(tx) => tx.tx().gas_limit,
        }
    }

    pub fn max_fee_per_gas(&self) -> u128 {
        match self {
            Self::Ethereum(tx) => tx.max_fee_per_gas(),
            Self::Pq(tx) => tx.tx().max_fee_per_gas,
        }
    }

    pub fn max_priority_fee_per_gas(&self) -> Option<u128> {
        match self {
            Self::Ethereum(tx) => tx.max_priority_fee_per_gas(),
            Self::Pq(tx) => Some(tx.tx().max_priority_fee_per_gas),
        }
    }

    pub fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match self {
            Self::Ethereum(tx) => tx.effective_gas_price(base_fee),
            Self::Pq(tx) => tx.effective_gas_price(base_fee),
        }
    }

    pub fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        match self {
            Self::Ethereum(tx) => tx.effective_tip_per_gas(base_fee),
            Self::Pq(tx) => tx.effective_tip_per_gas(base_fee),
        }
    }

    pub fn kind(&self) -> TxKind {
        match self {
            Self::Ethereum(tx) => tx.kind(),
            Self::Pq(tx) => tx.tx().kind(),
        }
    }

    pub fn to(&self) -> Option<Address> {
        match self {
            Self::Ethereum(tx) => tx.to(),
            Self::Pq(tx) => tx.tx().to,
        }
    }

    pub fn value(&self) -> U256 {
        match self {
            Self::Ethereum(tx) => tx.value(),
            Self::Pq(tx) => tx.tx().value,
        }
    }

    pub fn input(&self) -> &Bytes {
        match self {
            Self::Ethereum(tx) => tx.input(),
            Self::Pq(tx) => &tx.tx().data,
        }
    }

    pub fn access_list(&self) -> Option<&AccessList> {
        match self {
            Self::Ethereum(tx) => tx.access_list(),
            Self::Pq(tx) => Some(&tx.tx().access_list),
        }
    }

    pub fn is_eip4844(&self) -> bool {
        match self {
            Self::Ethereum(tx) => tx.is_eip4844(),
            Self::Pq(_) => false,
        }
    }

    pub fn is_legacy(&self) -> bool {
        match self {
            Self::Ethereum(tx) => tx.is_legacy(),
            Self::Pq(_) => false,
        }
    }

    pub fn is_dynamic_fee(&self) -> bool {
        match self {
            Self::Ethereum(tx) => tx.is_dynamic_fee(),
            Self::Pq(_) => true,
        }
    }
}

/// RLP encoding inside a block body (`BlockBody.transactions`).
///
/// - Classical transactions delegate directly to `TxEnvelope::encode`, giving
///   100% byte-for-byte parity with Ethereum and Go for all historical blocks.
/// - Typed PQ transactions (`0x50`) are wrapped as an RLP byte string carrying
///   `0x50 || rlp_payload`, matching EIP-2718 block-body encoding.
impl Encodable for LuxTx {
    fn encode(&self, out: &mut dyn BufMut) {
        match self {
            Self::Ethereum(tx) => tx.encode(out),
            Self::Pq(tx) => {
                let bytes = tx.encoded_2718();
                bytes.as_slice().encode(out);
            }
        }
    }

    fn length(&self) -> usize {
        match self {
            Self::Ethereum(tx) => tx.length(),
            Self::Pq(tx) => {
                let bytes = tx.encoded_2718();
                bytes.as_slice().length()
            }
        }
    }
}

impl Decodable for LuxTx {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        if peek_typed_rlp_string_tag(buf) == Some(PQ_TX_TYPE) {
            let header = RlpHeader::decode(buf)?;
            if header.list {
                return Err(alloy_rlp::Error::UnexpectedList);
            }
            if buf.len() < header.payload_length {
                return Err(alloy_rlp::Error::InputTooShort);
            }
            let (raw, rest) = buf.split_at(header.payload_length);
            *buf = rest;
            let mut slice = raw;
            Self::decode_2718(&mut slice)
                .map_err(|_| alloy_rlp::Error::Custom("invalid PQ transaction"))
        } else {
            TxEnvelope::decode(buf).map(Self::Ethereum)
        }
    }
}

/// Unified Lux EVM receipt envelope supporting both classical Ethereum receipts
/// and native Post-Quantum `0x50` receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LuxReceipt {
    /// Classical Ethereum receipt envelope (Legacy .. EIP-7702).
    Ethereum(ReceiptEnvelope),
    /// Native Post-Quantum EIP-2718 `0x50` receipt (`0x50 || rlp(ReceiptWithBloom)`).
    Pq(ReceiptWithBloom),
}

impl From<ReceiptEnvelope> for LuxReceipt {
    fn from(r: ReceiptEnvelope) -> Self {
        Self::Ethereum(r)
    }
}

impl LuxReceipt {
    /// EIP-2718 type byte of this receipt.
    pub fn tx_type_byte(&self) -> u8 {
        match self {
            Self::Ethereum(r) => r.ty(),
            Self::Pq(_) => PQ_TX_TYPE,
        }
    }

    /// Underlying `ReceiptWithBloom`.
    pub fn as_receipt_with_bloom(&self) -> &ReceiptWithBloom {
        match self {
            Self::Ethereum(r) => match r {
                ReceiptEnvelope::Legacy(x)
                | ReceiptEnvelope::Eip2930(x)
                | ReceiptEnvelope::Eip1559(x)
                | ReceiptEnvelope::Eip4844(x)
                | ReceiptEnvelope::Eip7702(x) => x,
            },
            Self::Pq(x) => x,
        }
    }

    pub fn cumulative_gas_used(&self) -> u64 {
        self.as_receipt_with_bloom().receipt.cumulative_gas_used
    }

    pub fn logs_bloom(&self) -> Bloom {
        self.as_receipt_with_bloom().logs_bloom
    }

    pub fn logs(&self) -> &[Log] {
        &self.as_receipt_with_bloom().receipt.logs
    }

    /// Encode in EIP-2718 trie format (`0x50 || rlp(ReceiptWithBloom)` for PQ).
    pub fn encoded_2718(&self) -> Vec<u8> {
        match self {
            Self::Ethereum(r) => r.encoded_2718(),
            Self::Pq(r) => {
                let mut out = Vec::with_capacity(1 + r.length());
                out.push(PQ_TX_TYPE);
                r.encode(&mut out);
                out
            }
        }
    }
}

impl Encodable for LuxReceipt {
    fn encode(&self, out: &mut dyn BufMut) {
        match self {
            Self::Ethereum(r) => r.encode(out),
            Self::Pq(_) => {
                let bytes = self.encoded_2718();
                bytes.as_slice().encode(out);
            }
        }
    }

    fn length(&self) -> usize {
        match self {
            Self::Ethereum(r) => r.length(),
            Self::Pq(_) => {
                let bytes = self.encoded_2718();
                bytes.as_slice().length()
            }
        }
    }
}

impl Decodable for LuxReceipt {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        if peek_typed_rlp_string_tag(buf) == Some(PQ_TX_TYPE) {
            let header = RlpHeader::decode(buf)?;
            if header.list {
                return Err(alloy_rlp::Error::UnexpectedList);
            }
            if buf.len() < header.payload_length {
                return Err(alloy_rlp::Error::InputTooShort);
            }
            let (raw, rest) = buf.split_at(header.payload_length);
            *buf = rest;
            let Some((&tag, mut payload)) = raw.split_first() else {
                return Err(alloy_rlp::Error::InputTooShort);
            };
            if tag != PQ_TX_TYPE {
                return Err(alloy_rlp::Error::Custom("unexpected PQ receipt type"));
            }
            let r = ReceiptWithBloom::decode(&mut payload)?;
            if !payload.is_empty() {
                return Err(alloy_rlp::Error::Custom("trailing bytes in PQ receipt"));
            }
            Ok(Self::Pq(r))
        } else {
            ReceiptEnvelope::decode(buf).map(Self::Ethereum)
        }
    }
}

/// Without consuming `buf`, inspect whether the next RLP item is a byte string
/// whose first byte is an EIP-2718 type tag, returning that first byte.
fn peek_typed_rlp_string_tag(buf: &[u8]) -> Option<u8> {
    let mut copy = buf;
    let header = RlpHeader::decode(&mut copy).ok()?;
    if header.list || header.payload_length == 0 {
        return None;
    }
    copy.first().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Eip658Value, Receipt};
    use alloy_primitives::address;
    use ml_dsa::Seed;

    fn sample_tx(chain_id: u64, nonce: u64) -> TxPq {
        TxPq {
            chain_id,
            nonce,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 100_000,
            to: Some(address!("00000000000000000000000000000000000000ff")),
            value: U256::from(1_234u64),
            data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            access_list: AccessList::default(),
            sig_scheme: PqSigScheme::MlDsa65,
            public_key: Bytes::new(),
        }
    }

    #[test]
    fn mldsa65_sign_encode_decode_and_recover_matches_hip0085() {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from([0x11u8; 32]));
        let signed = sample_tx(36963, 7).sign_mldsa65(&sk);
        let pk_bytes = sk.verifying_key().encode();
        // HIP-0085 exact 20-byte EVM compatibility address for ML-DSA-65.
        let hip0085_addr = Address::from_slice(&keccak256(pk_bytes.as_slice())[12..]);
        let expected_sender = derive_pq_address(PqSigScheme::MlDsa65, pk_bytes.as_slice());
        assert_eq!(expected_sender, hip0085_addr);

        let raw = signed.encoded_2718();
        assert_eq!(raw[0], PQ_TX_TYPE);

        let decoded = LuxTx::decode_2718(&mut &raw[..]).expect("decodes 0x50 tx");
        assert!(decoded.is_pq());
        assert!(!decoded.is_classical());
        assert_eq!(decoded.tx_type_byte(), PQ_TX_TYPE);
        assert_eq!(decoded.tx_hash(), signed.tx_hash());
        assert_eq!(decoded.chain_id(), Some(36963));
        assert_eq!(decoded.nonce(), 7);
        assert_eq!(
            decoded.recover_signer().expect("verifies ML-DSA-65"),
            expected_sender
        );
    }

    #[test]
    fn mldsa87_sign_encode_decode_and_recover() {
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&Seed::from([0x22u8; 32]));
        let signed = sample_tx(96369, 0).sign_mldsa87(&sk);
        let expected_sender = derive_pq_address(
            PqSigScheme::MlDsa87,
            sk.verifying_key().encode().as_slice(),
        );

        let raw = signed.encoded_2718();
        assert_eq!(raw[0], PQ_TX_TYPE);
        let decoded = LuxTx::decode_2718(&mut &raw[..]).expect("decodes ML-DSA-87 tx");
        assert_eq!(
            decoded.recover_signer().expect("verifies ML-DSA-87"),
            expected_sender
        );
    }

    #[test]
    fn slhdsa_sha2_128s_sign_encode_decode_and_recover() {
        let sk = SlhDsaSigningKey::<Sha2_128s>::slh_keygen_internal(
            &[0x55u8; 16],
            &[0x66u8; 16],
            &[0x77u8; 16],
        );
        let signed = sample_tx(36963, 3).sign_slhdsa_sha2_128s(&sk);
        let pk_bytes = sk.as_ref().to_bytes();
        let expected_sender =
            derive_pq_address(PqSigScheme::SlhDsaSha2_128s, pk_bytes.as_slice());

        let raw = signed.encoded_2718();
        assert_eq!(raw[0], PQ_TX_TYPE);
        let decoded = LuxTx::decode_2718(&mut &raw[..]).expect("decodes SLH-DSA-SHA2-128s tx");
        assert_eq!(
            decoded.recover_signer().expect("verifies SLH-DSA-SHA2-128s"),
            expected_sender
        );

        // Flip a byte in the SLH-DSA signature and confirm rejection.
        let mut bad_sig = signed.signature().to_vec();
        bad_sig[100] ^= 0x01;
        let tampered = SignedPqTx::new(signed.tx().clone(), Bytes::from(bad_sig));
        assert_eq!(
            tampered.verify_and_recover(),
            Err(PqTxError::InvalidSignature)
        );
    }

    #[test]
    fn tampered_signature_or_field_is_rejected() {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from([0x33u8; 32]));
        let signed = sample_tx(36963, 0).sign_mldsa65(&sk);

        // Flip a byte in the signature.
        let mut bad_sig = signed.signature().to_vec();
        bad_sig[42] ^= 0x01;
        let tampered_sig = SignedPqTx::new(signed.tx().clone(), Bytes::from(bad_sig));
        assert_eq!(
            tampered_sig.verify_and_recover(),
            Err(PqTxError::InvalidSignature)
        );

        // Mutate chain_id after signing.
        let mut wrong_chain = signed.tx().clone();
        wrong_chain.chain_id = 99999;
        let tampered_chain = SignedPqTx::new(wrong_chain, signed.signature().clone());
        assert_eq!(
            tampered_chain.verify_and_recover(),
            Err(PqTxError::InvalidSignature)
        );

        // Mutate value after signing.
        let mut wrong_value = signed.tx().clone();
        wrong_value.value += U256::from(1u64);
        let tampered_value = SignedPqTx::new(wrong_value, signed.signature().clone());
        assert_eq!(
            tampered_value.verify_and_recover(),
            Err(PqTxError::InvalidSignature)
        );
    }

    #[test]
    fn scheme_binding_separates_addresses() {
        let key = [0xabu8; 32];
        assert_ne!(
            derive_pq_address(PqSigScheme::MlDsa65, &key),
            derive_pq_address(PqSigScheme::MlDsa87, &key)
        );
        assert_ne!(
            derive_pq_address(PqSigScheme::MlDsa65, &key),
            derive_pq_address(PqSigScheme::SlhDsaSha2_128s, &key)
        );
        assert_ne!(
            derive_pq_address(PqSigScheme::MlDsa87, &key),
            derive_pq_address(PqSigScheme::SlhDsaSha2_128s, &key)
        );
    }

    #[test]
    fn rlp_block_list_round_trips_pq_transactions_and_receipts() {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from([0x44u8; 32]));
        let tx = LuxTx::Pq(sample_tx(36963, 1).sign_mldsa65(&sk));
        let mut list_bytes = Vec::new();
        alloy_rlp::encode_list(std::slice::from_ref(&tx), &mut list_bytes);
        let decoded: Vec<LuxTx> = Vec::decode(&mut &list_bytes[..]).expect("decodes list");
        assert_eq!(decoded, vec![tx]);

        let receipt = LuxReceipt::Pq(
            Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: 21_000,
                logs: vec![],
            }
            .with_bloom(),
        );
        let mut receipt_bytes = Vec::new();
        alloy_rlp::encode_list(std::slice::from_ref(&receipt), &mut receipt_bytes);
        let decoded_r: Vec<LuxReceipt> =
            Vec::decode(&mut &receipt_bytes[..]).expect("decodes receipts");
        assert_eq!(decoded_r, vec![receipt]);
        assert_eq!(decoded_r[0].encoded_2718()[0], PQ_TX_TYPE);
    }

    /// Canonical HIP-0085 / LP-4294 cross-client golden vectors for EIP-2718 `0x50`.
    ///
    /// Every seed is a transparent nothing-up-my-sleeve `SHA-256` digest of its
    /// specification phrase, and every transaction field carries real protocol
    /// meaning across the Hanzo (`36963`), Lux (`96369`), and Zoo (`200200`)
    /// mainnets. Locks exact wire RLP bytes, `signing_hash`, `tx_hash`, FIPS 204
    /// context-separated deterministic signatures (`b"lux-evm-pq-tx-v1"`), and
    /// HIP-0085 / scheme-domain-separated sender addresses across Rust, Go, and C++.
    #[test]
    fn hip0085_golden_vectors_lock_cross_client_wire_parity() {
        use alloy_eips::eip2930::AccessListItem;
        use alloy_primitives::{b256, hex};
        use sha2::{Digest as _, Sha256};

        struct GoldenSpec {
            name: &'static str,
            phrase: &'static str,
            seed: B256,
            scheme: PqSigScheme,
            sender: Address,
            pk_keccak: B256,
            signing_hash: B256,
            sig_keccak: B256,
            tx_hash: B256,
            raw_sha256: B256,
            raw_len: usize,
            raw_prefix: &'static str,
            raw_suffix: &'static str,
        }

        fn seed_from_phrase(phrase: &str, expected: B256) -> Seed {
            let digest = Sha256::digest(phrase.as_bytes());
            assert_eq!(B256::from_slice(&digest), expected, "seed phrase hash");
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&digest);
            Seed::from(bytes)
        }

        fn verify_golden(spec: &GoldenSpec, signed: &SignedPqTx) {
            let raw = signed.encoded_2718();
            assert_eq!(
                signed.tx().public_key.len(),
                spec.scheme.public_key_len(),
                "{}: pk len",
                spec.name
            );
            assert_eq!(
                signed.signature().len(),
                spec.scheme.signature_len(),
                "{}: sig len",
                spec.name
            );
            assert_eq!(
                keccak256(signed.tx().public_key.as_ref()),
                spec.pk_keccak,
                "{}: pk keccak",
                spec.name
            );
            assert_eq!(
                signed.tx().sender_address(),
                spec.sender,
                "{}: sender",
                spec.name
            );
            assert_eq!(
                signed.tx().signing_hash(),
                spec.signing_hash,
                "{}: signing_hash",
                spec.name
            );
            assert_eq!(
                keccak256(signed.signature().as_ref()),
                spec.sig_keccak,
                "{}: sig keccak",
                spec.name
            );
            assert_eq!(*signed.tx_hash(), spec.tx_hash, "{}: tx_hash", spec.name);
            assert_eq!(raw.len(), spec.raw_len, "{}: raw_len", spec.name);
            assert_eq!(
                B256::from_slice(&Sha256::digest(&raw)),
                spec.raw_sha256,
                "{}: raw_sha256",
                spec.name
            );
            assert_eq!(
                hex::encode(&raw[..64]),
                spec.raw_prefix,
                "{}: raw_prefix",
                spec.name
            );
            assert_eq!(
                hex::encode(&raw[raw.len() - 32..]),
                spec.raw_suffix,
                "{}: raw_suffix",
                spec.name
            );

            let decoded = LuxTx::decode_2718(&mut &raw[..]).expect("golden 0x50 tx decodes");
            assert_eq!(*decoded.tx_hash(), spec.tx_hash, "{}: decoded tx_hash", spec.name);
            assert_eq!(
                decoded
                    .recover_signer()
                    .expect("golden PQ signature verifies"),
                spec.sender,
                "{}: recovered sender",
                spec.name
            );
        }

        // Vector 1 — Hanzo Mainnet (36963), ML-DSA-65 canonical transfer (1.0 AI -> 0x...0085)
        const V1: GoldenSpec = GoldenSpec {
            name: "V1_MLDSA65_HANZO",
            phrase: "HIP-0085: Hanzo x Lux x Zoo Post-Quantum EVM Transaction (0x50)",
            seed: b256!("cd59fb536496333281f52bc7e06aae5e4d1332d8fde7ec0b0a2c563f019d0864"),
            scheme: PqSigScheme::MlDsa65,
            sender: address!("1a5b9a5372bbeab5b4eacd35e2373c91986653e6"),
            pk_keccak: b256!("a7e7076a5edb70a7ffcd2a8b1a5b9a5372bbeab5b4eacd35e2373c91986653e6"),
            signing_hash: b256!("bd0fc58ce8926474141dc36385764b83d584d29dbc9320c450de467621a27e31"),
            sig_keccak: b256!("ec5c3e1e8b802d1d6f50d390cb796d0a2e2ef8bee93c53df1741b76b5930c2ac"),
            tx_hash: b256!("21bfdd5129454e8fa2005bf4dad273f008234c34ef66eed329869c621e8bb5de"),
            raw_sha256: b256!("1f233d216aff67e09590f5d8f513fbe9fa2439ee5be64adf3e1a51cf71a5ec6d"),
            raw_len: 5352,
            raw_prefix: "50f914e482906380843b9aca008505d21dba008253e8940000000000000000000000000000000000000085880de0b6b3a76400009e4849502d303038353a2051",
            raw_suffix: "275fa9b7d3000000000000000000000000000000000000000000040912161d22",
        };
        let v1_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_from_phrase(V1.phrase, V1.seed));
        let v1_signed = TxPq {
            chain_id: 36963,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 25_000_000_000,
            gas_limit: 21_480, // exact intrinsic gas: 21_000 + 30 * 16
            to: Some(address!("0000000000000000000000000000000000000085")),
            value: U256::from(1_000_000_000_000_000_000u128), // 1.0 AI
            data: Bytes::from_static(b"HIP-0085: Quantum-Safe Forever"),
            access_list: AccessList::default(),
            sig_scheme: PqSigScheme::MlDsa65,
            public_key: Bytes::new(),
        }
        .sign_mldsa65(&v1_sk);
        verify_golden(&V1, &v1_signed);

        // Vector 2 — Lux Mainnet (96369), ML-DSA-65 contract creation + LP-4090 access list
        const V2: GoldenSpec = GoldenSpec {
            name: "V2_MLDSA65_LUX_CREATE",
            phrase: "HIP-0085: Hanzo x Lux x Zoo Post-Quantum Contract Creation (0x50)",
            seed: b256!("28f5a39d27dfd33504f8e65025ffe3d7c98c988f9ff90ec478f46d1fbfabfde7"),
            scheme: PqSigScheme::MlDsa65,
            sender: address!("b49a4f58d6bff3c2479065f4ea2aacb79d3312c6"),
            pk_keccak: b256!("c3326d232d69781cb0be8d71b49a4f58d6bff3c2479065f4ea2aacb79d3312c6"),
            signing_hash: b256!("fd055aa6841b69ba62b7028a218e3364c393094cd1b274d2d4766f19a18ba5af"),
            sig_keccak: b256!("6c03e2d2cfbc747ba9d4de61db6e770573ce9b1aec506d93fe3324b918afec0e"),
            tx_hash: b256!("e7a9d98599afcbd1bdbbdf07badc16f98745dd8c866f23225c9d458a28f5f6bc"),
            raw_sha256: b256!("ec28cab2db64b0c4b8a4dcf4021893257688b2228eb29678cb1593c59a3b0f67"),
            raw_len: 5394,
            raw_prefix: "50f9150e8301787180843b9aca008505d21dba00830186a0808086605060005500f85bf859940200000000000000000000000000000000000006f842a0000000",
            raw_suffix: "3e71759da6bff40000000000000000000000000000000000000004050a141c24",
        };
        let v2_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_from_phrase(V2.phrase, V2.seed));
        let v2_signed = TxPq {
            chain_id: 96369,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 25_000_000_000,
            gas_limit: 100_000, // LP-4090 MLDSA65_GAS
            to: None,
            value: U256::ZERO,
            // PUSH1 0x50 PUSH1 0x00 SSTORE STOP
            data: Bytes::from_static(&[0x60, 0x50, 0x60, 0x00, 0x55, 0x00]),
            access_list: AccessList(vec![AccessListItem {
                // LP-4090 canonical ML-DSA Verify precompile
                address: address!("0200000000000000000000000000000000000006"),
                storage_keys: vec![
                    b256!("0000000000000000000000000000000000000000000000000000000000000050"),
                    b256!("0000000000000000000000000000000000000000000000000000000000000085"),
                ],
            }]),
            sig_scheme: PqSigScheme::MlDsa65,
            public_key: Bytes::new(),
        }
        .sign_mldsa65(&v2_sk);
        verify_golden(&V2, &v2_signed);

        // Vector 3 — Zoo Mainnet (200200), ML-DSA-87 NIST Level 5 transfer (1.0 ZOO -> LP-9999)
        const V3: GoldenSpec = GoldenSpec {
            name: "V3_MLDSA87_ZOO",
            phrase: "HIP-0085: Hanzo x Lux x Zoo ML-DSA-87 Transaction (0x50)",
            seed: b256!("b2fbc021c9f9758893096ec28f1c7aa2e0f38337e8c4921e66ec8100b05eb588"),
            scheme: PqSigScheme::MlDsa87,
            sender: address!("26e85146893b755f3715f314aef579859461398a"),
            pk_keccak: b256!("412324c7c1f0ead83b70615471ace48fa89688968a362279e618ea89d0bc0406"),
            signing_hash: b256!("dbf4d7abbcd247aa5d20a668713116fef22e353b23269588b3b2e29411ba1ef9"),
            sig_keccak: b256!("feea8ed52fa2471a5c9a8dc77afccc87193f88f51aef4ce9d8d8f7f16e3bc20b"),
            tx_hash: b256!("3159bc86dba0b31090e4b78d574798d23679c569e6668b2130185a3295e26a69"),
            raw_sha256: b256!("120e0496cb65f25d5620deb7086f99c987b26a8398b5cb0bb4d788a411d926ff"),
            raw_len: 7312,
            raw_prefix: "50f91c8c83030e0880843b9aca008505d21dba008253f8940000000000000000000000000000000000009999880de0b6b3a76400009f4849502d303038353a20",
            raw_suffix: "d01819283b7cff0000000000000000000000000000000000050f1821262a343a",
        };
        let v3_sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed_from_phrase(V3.phrase, V3.seed));
        let v3_signed = TxPq {
            chain_id: 200200,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 25_000_000_000,
            gas_limit: 21_496, // exact intrinsic gas: 21_000 + 31 * 16
            to: Some(address!("0000000000000000000000000000000000009999")),
            value: U256::from(1_000_000_000_000_000_000u128), // 1.0 ZOO
            data: Bytes::from_static(b"HIP-0085: Zoo Open Intelligence"),
            access_list: AccessList::default(),
            sig_scheme: PqSigScheme::MlDsa87,
            public_key: Bytes::new(),
        }
        .sign_mldsa87(&v3_sk);
        verify_golden(&V3, &v3_signed);
    }
}
