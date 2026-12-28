// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Leaderless on-chain CLOB DEX precompile suite (`0x...9999`..`0x...9996`).
//!
//! Every validator executes the exact same deterministic orderbook matching and
//! settlement logic directly against EVM contract storage under `0x...9999`
//! (`SETTLE_ADDRESS`). Zero centralized matching server, zero floating-point
//! math, and full EVM journal rollback on revert.
//!
//! - `0x...9999` (`SETTLE_ADDRESS`): sole value-moving & storage-writing kernel
//!   (`initialize`, `createMarket`, `placeOrder`, `cancelOrder`,
//!   `modifyLiquidity`, `swap`, `deposit`, `withdraw`, `balanceOf`, `extsload`).
//! - `0x...9998` (`QUOTER_ADDRESS`): strictly read-only swap-quote view
//!   (`quoteExactInputSingle` and canonical LP-9998 quote aliases).
//! - `0x...9997` (`VIEW_ADDRESS`): strictly read-only market/book/order view
//!   (`getPoolId`, `getPool`, `getMarket`, `getSlot0`, `getLiquidity`,
//!   `getBestBidAsk`, `getDepth`, `getOpenOrders`, `getReceiptStatus`,
//!   `getHaltStatus`).
//! - `0x...9996` (`POSITION_ADDRESS`): position/order adapter composing `0x9999`
//!   (`positionsOf`, `getOpenOrders`, `positionInfo`, `getOrder`, `placeLimit`,
//!   `cancelLimit`, `mint`/`openPosition`, `burn`/`closePosition`,
//!   `increaseLiquidity`, `decreaseLiquidity`, `modifyPosition`).

pub mod abi;
pub mod book;
pub mod exec;
pub mod store;

#[cfg(test)]
mod tests;

use alloy_primitives::{address, Address, Log, B256, U256};

/// `0x...9999` — V4 PoolManager / CLOB Settlement kernel (sole storage writer).
pub const SETTLE_ADDRESS: Address = address!("0x0000000000000000000000000000000000009999");

/// `0x...9998` — Read-only swap Quoter view.
pub const QUOTER_ADDRESS: Address = address!("0x0000000000000000000000000000000000009998");

/// `0x...9997` — Read-only StateView (markets, best bid/ask, depth, open orders).
pub const VIEW_ADDRESS: Address = address!("0x0000000000000000000000000000000000009997");

/// `0x...9996` — CLOB PositionManager adapter (composes `0x...9999`).
pub const POSITION_ADDRESS: Address = address!("0x0000000000000000000000000000000000009996");

/// All four canonical LP-9999 DEX precompile addresses.
pub const ADDRESSES: [Address; 4] = [
    SETTLE_ADDRESS,
    QUOTER_ADDRESS,
    VIEW_ADDRESS,
    POSITION_ADDRESS,
];

/// Fixed-point 1e18 price scale (quote units per 1e18 base units).
pub const PRICE_SCALE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// Fee denominator in hundredths of a bip (1_000_000 = 100%, 3000 = 0.30%).
pub const FEE_DENOM: u64 = 1_000_000;

/// Maximum permitted pool fee (10% = 100_000 pips).
pub const MAX_FEE_PIPS: u32 = 100_000;

/// Maximum open orders tracked in one pool's active book (bounded deterministic gas).
pub const MAX_BOOK_ORDERS: usize = 256;

/// Returns `true` when `addr` is one of the four DEX precompiles (`0x9996..0x9999`).
pub fn is_dex_address(addr: &Address) -> bool {
    *addr == SETTLE_ADDRESS
        || *addr == QUOTER_ADDRESS
        || *addr == VIEW_ADDRESS
        || *addr == POSITION_ADDRESS
}

/// Config key name reported in precompile error contexts.
pub fn config_key(addr: &Address) -> &'static str {
    if *addr == SETTLE_ADDRESS {
        "dexSettleConfig"
    } else if *addr == QUOTER_ADDRESS {
        "dexQuoterConfig"
    } else if *addr == VIEW_ADDRESS {
        "dexStateViewConfig"
    } else if *addr == POSITION_ADDRESS {
        "dexPositionManagerConfig"
    } else {
        "dex"
    }
}

/// EVM state seam used by the DEX precompiles.
pub trait Host {
    /// Read a 32-byte storage slot from `who`.
    fn get(&mut self, who: Address, key: B256) -> B256;
    /// Write a 32-byte storage slot on `who`.
    fn set(&mut self, who: Address, key: B256, value: B256);
    /// Transfer native balance from `from` to `to`; returns `false` on insufficient balance.
    fn transfer_native(&mut self, from: Address, to: Address, amount: U256) -> bool;
    /// Current block timestamp (seconds).
    fn timestamp(&self) -> u64;
    /// Current block number.
    fn block_number(&self) -> u64;
    /// Emit an EVM log entry.
    fn log(&mut self, log: Log);
}

/// Read-only projection over any [`Host`]. Structurally incapable of writing
/// storage, transferring balances, or emitting logs — enforced by type for
/// `0x9998` Quoter and `0x9997` StateView.
pub struct ReadOnlyHost<'a, H: Host> {
    inner: &'a mut H,
}

impl<'a, H: Host> ReadOnlyHost<'a, H> {
    pub fn new(inner: &'a mut H) -> Self {
        Self { inner }
    }

    pub fn get(&mut self, who: Address, key: B256) -> B256 {
        self.inner.get(who, key)
    }

    pub fn timestamp(&self) -> u64 {
        self.inner.timestamp()
    }

    pub fn block_number(&self) -> u64 {
        self.inner.block_number()
    }
}

/// Execution errors surfaced by the DEX precompile suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ReadOnly,
    OutOfGas,
    ShortInput,
    UnknownSelector,
    WrongContext,
    InvalidPoolKey,
    MarketAlreadyExists,
    MarketNotFound,
    InvalidAmount,
    InvalidPrice,
    InvalidSide,
    InsufficientBalance,
    BookFull,
    OrderNotFound,
    NotOrderOwner,
    OrderNotOpen,
    Halted,
    Unsupported,
    Overflow,
}

impl Error {
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadOnly => "dex: write in static context",
            Self::OutOfGas => "dex: out of gas",
            Self::ShortInput => "dex: input too short",
            Self::UnknownSelector => "dex: unknown selector",
            Self::WrongContext => "dex: delegatecall rejected",
            Self::InvalidPoolKey => "dex: invalid pool key",
            Self::MarketAlreadyExists => "dex: market already initialized",
            Self::MarketNotFound => "dex: market not found",
            Self::InvalidAmount => "dex: invalid amount",
            Self::InvalidPrice => "dex: invalid price",
            Self::InvalidSide => "dex: invalid order side",
            Self::InsufficientBalance => "dex: insufficient vault balance",
            Self::BookFull => "dex: order book capacity reached",
            Self::OrderNotFound => "dex: order not found",
            Self::NotOrderOwner => "dex: caller is not order owner",
            Self::OrderNotOpen => "dex: order is not open",
            Self::Halted => "dex: market halted",
            Self::Unsupported => "dex: unsupported operation",
            Self::Overflow => "dex: arithmetic overflow",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for Error {}

/// Result of one precompile invocation: remaining gas and output bytes or error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub gas: u64,
    pub result: Result<Vec<u8>, Error>,
}

/// Dispatch a call into the DEX precompile suite (`0x9996..0x9999`).
#[allow(clippy::too_many_arguments)]
pub fn run<H: Host>(
    host: &mut H,
    code_addr: Address,
    target_addr: Address,
    caller: Address,
    value: U256,
    input: &[u8],
    gas_limit: u64,
    is_static: bool,
) -> Outcome {
    exec::dispatch(
        host,
        code_addr,
        target_addr,
        caller,
        value,
        input,
        gas_limit,
        is_static,
    )
}
