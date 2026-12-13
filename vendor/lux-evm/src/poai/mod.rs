// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Proof-of-AI crediting (HIP-0001 emission, HIP-1479 attestation).
//!
//! The same precompile `luxfi/precompile/ai` runs on a Go EVM, at the same
//! address, over the same storage layout, with the same inputs giving the same
//! state diff. The two share a vector file and neither is the other's oracle.
//!
//! One implementation, configured by the chain: the A-chain it trusts, the
//! attesters it pins, and whether $AI is its native coin or a token. A claim is
//! credited from an A-chain post-quantum attestation and nothing in calldata
//! but the envelope.
//!
//! The attestation lane this crate verifies is the ML-DSA-65 cert set. The
//! Corona Ringtail threshold lane has no verifier in Rust, so an envelope that
//! carries it is refused: a chain served by this node pins attesters.

pub mod envelope;
pub mod exec;
pub mod store;
pub mod value;

use alloy_primitives::{address, Address};

pub use exec::{required_gas, run, Host, Outcome};
pub use store::{configure, Asset, Config, Ledger, WorldLedger};

/// Where every chain registers it: `aiMiningConfig`.
pub const ADDRESS: Address = address!("0x0300000000000000000000000000000000000000");

/// The config key a chain names it by.
pub const CONFIG_KEY: &str = "aiMiningConfig";

/// The first four bytes of calldata, read as a big-endian `u32`.
pub mod selector {
    pub const VERIFY_MLDSA: u32 = 0x0100_0000;
    pub const MINT: u32 = 0x0700_0000;
    pub const CLAIMED: u32 = 0x0900_0000;
    pub const PARAMS: u32 = 0x0a00_0000;
    pub const APPLY_PARAMS: u32 = 0x0b00_0000;
    pub const APPLY_ANCHOR: u32 = 0x0c00_0000;
    pub const ERA_MINTED: u32 = 0x0d00_0000;
    pub const APPLY_ATTESTERS: u32 = 0x0e00_0000;
    pub const CLAIM_REPLAY: u32 = 0x0f00_0000;
}

/// Why a call was refused. Each variant is one error `luxfi/precompile/ai`
/// returns, and [`Error::name`] is the Go name the shared vectors use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ReadOnly,
    NotConfigured,
    WrongChain,
    Expired,
    VoidedGeneration,
    NoAnchor,
    UnknownParams,
    ScheduleViolation,
    AlreadyClaimed,
    StaleAnchor,
    ParamsStep,
    Recipient,
    Overflow,
    Short,
    OutOfGas,
    BadEnvelope,
    NotStrictPq,
    Params,
    Config,
    InvalidPublicKeySize,
    InvalidSignatureSize,
    UnknownSelector,
    Generation,
    Handoff,
    Anchor,
    ReplayProof,
    ReplayCap,
    Fee,
}

impl Error {
    /// The Go sentinel this stands for.
    pub const fn name(self) -> &'static str {
        match self {
            Error::ReadOnly => "ErrReadOnly",
            Error::NotConfigured => "ErrNotConfigured",
            Error::WrongChain => "ErrWrongChain",
            Error::Expired => "ErrExpired",
            Error::VoidedGeneration => "ErrVoidedGeneration",
            Error::NoAnchor => "ErrNoAnchor",
            Error::UnknownParams => "ErrUnknownParams",
            Error::ScheduleViolation => "ErrScheduleViolation",
            Error::AlreadyClaimed => "ErrAlreadyClaimed",
            Error::StaleAnchor => "ErrStaleAnchor",
            Error::ParamsStep => "ErrParamsStep",
            Error::Recipient => "ErrRecipient",
            Error::Overflow => "ErrOverflow",
            Error::Short => "ErrShort",
            Error::OutOfGas => "ErrOutOfGas",
            Error::BadEnvelope => "ErrBadEnvelope",
            Error::NotStrictPq => "ErrNotStrictPQ",
            Error::Params => "ErrParams",
            Error::Config => "ErrConfig",
            Error::InvalidPublicKeySize => "ErrInvalidPublicKeySize",
            Error::InvalidSignatureSize => "ErrInvalidSignatureSize",
            Error::UnknownSelector => "ErrUnknownSelector",
            Error::Generation => "ErrGeneration",
            Error::Handoff => "ErrHandoff",
            Error::Anchor => "ErrAnchor",
            Error::ReplayProof => "ErrReplayProof",
            Error::ReplayCap => "ErrReplayCap",
            Error::Fee => "ErrFee",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for Error {}
