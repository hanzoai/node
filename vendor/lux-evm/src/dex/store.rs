// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Deterministic EVM contract storage layout for the leaderless CLOB DEX.
//!
//! All mutable state lives under [`SETTLE_ADDRESS`] (`0x...9999`), keyed by
//! domain-separated `keccak256` slots (`dex.clob.v1.*`). Every validator
//! produces identical storage tries and state roots for identical blocks.

use alloy_primitives::{keccak256, Address, B256, U256};

use super::abi::{encode_address_word, encode_i32_word, encode_u256_word};
use super::{Error, Host, ReadOnlyHost, SETTLE_ADDRESS};

/// Order direction in a market (`currency0` = base, `currency1` = quote).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    /// Buy `currency0` (base) by escrowing `currency1` (quote).
    Bid = 0,
    /// Sell `currency0` (base) by escrowing `currency0` (base).
    Ask = 1,
}

impl Side {
    pub fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::Bid),
            1 => Ok(Self::Ask),
            _ => Err(Error::InvalidSide),
        }
    }
}

/// Lifecycle state of an on-chain CLOB order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OrderStatus {
    None = 0,
    Open = 1,
    Filled = 2,
    Cancelled = 3,
}

impl OrderStatus {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Open,
            2 => Self::Filled,
            3 => Self::Cancelled,
            _ => Self::None,
        }
    }
}

/// On-chain market metadata persisted under `SETTLE_ADDRESS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketRecord {
    pub status: u8,
    pub sqrt_price_x96: U256,
    pub tick: i32,
    pub currency0: Address,
    pub currency1: Address,
    pub fee: u32,
    pub tick_spacing: i32,
    pub creator: Address,
    pub order_seq: u64,
    pub total_locked: U256,
}

impl MarketRecord {
    pub const STATUS_ACTIVE: u8 = 1;

    pub fn is_active(&self) -> bool {
        self.status == Self::STATUS_ACTIVE
    }
}

/// On-chain resting or settled CLOB order record persisted under `SETTLE_ADDRESS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderRecord {
    pub id: B256,
    pub owner: Address,
    pub pool_id: B256,
    pub side: Side,
    pub status: OrderStatus,
    pub seq: u64,
    pub price_x18: U256,
    pub amount: U256,
    pub remaining: U256,
    pub locked_asset: B256,
    pub locked_amount: U256,
    pub tick_lower: i32,
    pub tick_upper: i32,
}

fn slot(domain: &[u8], parts: &[&[u8]]) -> B256 {
    let mut buf = Vec::with_capacity(domain.len() + parts.iter().map(|p| p.len()).sum::<usize>());
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(p);
    }
    keccak256(&buf)
}

fn market_slot(pool_id: B256, field: u8) -> B256 {
    slot(b"dex.clob.v1.market", &[pool_id.as_slice(), &[field]])
}

fn vault_slot(owner: Address, asset: Address) -> B256 {
    slot(b"dex.clob.v1.vault", &[owner.as_slice(), asset.as_slice()])
}

fn order_slot(order_id: B256, field: u8) -> B256 {
    slot(b"dex.clob.v1.order", &[order_id.as_slice(), &[field]])
}

fn pool_orders_len_slot(pool_id: B256) -> B256 {
    slot(b"dex.clob.v1.pool_orders.len", &[pool_id.as_slice()])
}

fn pool_orders_at_slot(pool_id: B256, idx: u64) -> B256 {
    slot(
        b"dex.clob.v1.pool_orders.at",
        &[pool_id.as_slice(), &idx.to_be_bytes()],
    )
}

fn owner_orders_len_slot(owner: Address) -> B256 {
    slot(b"dex.clob.v1.owner_orders.len", &[owner.as_slice()])
}

fn owner_orders_at_slot(owner: Address, idx: u64) -> B256 {
    slot(
        b"dex.clob.v1.owner_orders.at",
        &[owner.as_slice(), &idx.to_be_bytes()],
    )
}

fn halt_slot(pool_id: B256) -> B256 {
    slot(b"dex.clob.v1.halt", &[pool_id.as_slice()])
}

fn receipt_slot(receipt_id: B256) -> B256 {
    slot(b"dex.clob.v1.receipt", &[receipt_id.as_slice()])
}

fn read_u256_slot(get: &mut dyn FnMut(B256) -> B256, key: B256) -> U256 {
    U256::from_be_bytes(get(key).0)
}

fn read_addr_slot(get: &mut dyn FnMut(B256) -> B256, key: B256) -> Address {
    let w = get(key);
    Address::from_slice(&w.0[12..32])
}

fn read_i32_slot(get: &mut dyn FnMut(B256) -> B256, key: B256) -> i32 {
    let w = get(key);
    i32::from_be_bytes([w.0[28], w.0[29], w.0[30], w.0[31]])
}

fn load_market_with(get: &mut dyn FnMut(B256) -> B256, pool_id: B256) -> MarketRecord {
    let status = read_u256_slot(get, market_slot(pool_id, 0)).saturating_to::<u8>();
    let sqrt_price_x96 = read_u256_slot(get, market_slot(pool_id, 1));
    let tick = read_i32_slot(get, market_slot(pool_id, 2));
    let currency0 = read_addr_slot(get, market_slot(pool_id, 3));
    let currency1 = read_addr_slot(get, market_slot(pool_id, 4));
    let fee_spacing = read_u256_slot(get, market_slot(pool_id, 5)).saturating_to::<u64>();
    let fee = (fee_spacing & 0xffff_ffff) as u32;
    let tick_spacing = ((fee_spacing >> 32) & 0xffff_ffff) as u32 as i32;
    let creator = read_addr_slot(get, market_slot(pool_id, 6));
    let order_seq = read_u256_slot(get, market_slot(pool_id, 7)).saturating_to::<u64>();
    let total_locked = read_u256_slot(get, market_slot(pool_id, 8));
    MarketRecord {
        status,
        sqrt_price_x96,
        tick,
        currency0,
        currency1,
        fee,
        tick_spacing,
        creator,
        order_seq,
        total_locked,
    }
}

pub fn load_market<H: Host>(host: &mut H, pool_id: B256) -> MarketRecord {
    load_market_with(&mut |k| host.get(SETTLE_ADDRESS, k), pool_id)
}

pub fn load_market_ro<H: Host>(host: &mut ReadOnlyHost<'_, H>, pool_id: B256) -> MarketRecord {
    load_market_with(&mut |k| host.get(SETTLE_ADDRESS, k), pool_id)
}

pub fn save_market<H: Host>(host: &mut H, pool_id: B256, m: &MarketRecord) {
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 0),
        B256::from(encode_u256_word(U256::from(m.status))),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 1),
        B256::from(encode_u256_word(m.sqrt_price_x96)),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 2),
        B256::from(encode_i32_word(m.tick)),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 3),
        B256::from(encode_address_word(m.currency0)),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 4),
        B256::from(encode_address_word(m.currency1)),
    );
    let packed = (m.fee as u64) | (((m.tick_spacing as u32) as u64) << 32);
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 5),
        B256::from(encode_u256_word(U256::from(packed))),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 6),
        B256::from(encode_address_word(m.creator)),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 7),
        B256::from(encode_u256_word(U256::from(m.order_seq))),
    );
    host.set(
        SETTLE_ADDRESS,
        market_slot(pool_id, 8),
        B256::from(encode_u256_word(m.total_locked)),
    );
}

pub fn get_vault_balance<H: Host>(host: &mut H, owner: Address, asset: Address) -> U256 {
    U256::from_be_bytes(host.get(SETTLE_ADDRESS, vault_slot(owner, asset)).0)
}

pub fn set_vault_balance<H: Host>(host: &mut H, owner: Address, asset: Address, amount: U256) {
    host.set(
        SETTLE_ADDRESS,
        vault_slot(owner, asset),
        B256::from(encode_u256_word(amount)),
    );
}

pub fn credit_vault<H: Host>(
    host: &mut H,
    owner: Address,
    asset: Address,
    delta: U256,
) -> Result<U256, Error> {
    if delta.is_zero() {
        return Ok(get_vault_balance(host, owner, asset));
    }
    let cur = get_vault_balance(host, owner, asset);
    let next = cur.checked_add(delta).ok_or(Error::Overflow)?;
    set_vault_balance(host, owner, asset, next);
    Ok(next)
}

pub fn debit_vault<H: Host>(
    host: &mut H,
    owner: Address,
    asset: Address,
    delta: U256,
) -> Result<U256, Error> {
    if delta.is_zero() {
        return Ok(get_vault_balance(host, owner, asset));
    }
    let cur = get_vault_balance(host, owner, asset);
    let next = cur.checked_sub(delta).ok_or(Error::InsufficientBalance)?;
    set_vault_balance(host, owner, asset, next);
    Ok(next)
}

fn load_order_with(get: &mut dyn FnMut(B256) -> B256, id: B256) -> Option<OrderRecord> {
    let packed = read_u256_slot(get, order_slot(id, 2)).saturating_to::<u128>();
    let status = OrderStatus::from_u8(((packed >> 8) & 0xff) as u8);
    if status == OrderStatus::None {
        return None;
    }
    let side = Side::from_u8((packed & 0xff) as u8).ok()?;
    let seq = ((packed >> 16) & 0xffff_ffff_ffff_ffff) as u64;
    Some(OrderRecord {
        id,
        owner: read_addr_slot(get, order_slot(id, 0)),
        pool_id: get(order_slot(id, 1)),
        side,
        status,
        seq,
        price_x18: read_u256_slot(get, order_slot(id, 3)),
        amount: read_u256_slot(get, order_slot(id, 4)),
        remaining: read_u256_slot(get, order_slot(id, 5)),
        locked_asset: get(order_slot(id, 6)),
        locked_amount: read_u256_slot(get, order_slot(id, 7)),
        tick_lower: read_i32_slot(get, order_slot(id, 8)),
        tick_upper: read_i32_slot(get, order_slot(id, 9)),
    })
}

pub fn load_order<H: Host>(host: &mut H, id: B256) -> Option<OrderRecord> {
    load_order_with(&mut |k| host.get(SETTLE_ADDRESS, k), id)
}

pub fn load_order_ro<H: Host>(host: &mut ReadOnlyHost<'_, H>, id: B256) -> Option<OrderRecord> {
    load_order_with(&mut |k| host.get(SETTLE_ADDRESS, k), id)
}

pub fn save_order<H: Host>(host: &mut H, o: &OrderRecord) {
    let packed = (o.side as u128) | ((o.status as u128) << 8) | ((o.seq as u128) << 16);
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 0),
        B256::from(encode_address_word(o.owner)),
    );
    host.set(SETTLE_ADDRESS, order_slot(o.id, 1), o.pool_id);
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 2),
        B256::from(encode_u256_word(U256::from(packed))),
    );
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 3),
        B256::from(encode_u256_word(o.price_x18)),
    );
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 4),
        B256::from(encode_u256_word(o.amount)),
    );
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 5),
        B256::from(encode_u256_word(o.remaining)),
    );
    host.set(SETTLE_ADDRESS, order_slot(o.id, 6), o.locked_asset);
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 7),
        B256::from(encode_u256_word(o.locked_amount)),
    );
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 8),
        B256::from(encode_i32_word(o.tick_lower)),
    );
    host.set(
        SETTLE_ADDRESS,
        order_slot(o.id, 9),
        B256::from(encode_i32_word(o.tick_upper)),
    );
}

fn load_pool_order_ids_with(get: &mut dyn FnMut(B256) -> B256, pool_id: B256) -> Vec<B256> {
    let len = read_u256_slot(get, pool_orders_len_slot(pool_id)).saturating_to::<u64>();
    let mut ids = Vec::with_capacity(len as usize);
    for i in 0..len {
        ids.push(get(pool_orders_at_slot(pool_id, i)));
    }
    ids
}

pub fn load_pool_orders<H: Host>(host: &mut H, pool_id: B256) -> Vec<OrderRecord> {
    let ids = load_pool_order_ids_with(&mut |k| host.get(SETTLE_ADDRESS, k), pool_id);
    ids.into_iter()
        .filter_map(|id| load_order(host, id))
        .filter(|o| o.status == OrderStatus::Open && !o.remaining.is_zero())
        .collect()
}

pub fn load_pool_orders_ro<H: Host>(
    host: &mut ReadOnlyHost<'_, H>,
    pool_id: B256,
) -> Vec<OrderRecord> {
    let ids = load_pool_order_ids_with(&mut |k| host.get(SETTLE_ADDRESS, k), pool_id);
    ids.into_iter()
        .filter_map(|id| load_order_ro(host, id))
        .filter(|o| o.status == OrderStatus::Open && !o.remaining.is_zero())
        .collect()
}

pub fn push_pool_order<H: Host>(host: &mut H, pool_id: B256, order_id: B256) {
    let len = U256::from_be_bytes(host.get(SETTLE_ADDRESS, pool_orders_len_slot(pool_id)).0)
        .saturating_to::<u64>();
    host.set(SETTLE_ADDRESS, pool_orders_at_slot(pool_id, len), order_id);
    host.set(
        SETTLE_ADDRESS,
        pool_orders_len_slot(pool_id),
        B256::from(encode_u256_word(U256::from(len + 1))),
    );
}

pub fn remove_pool_order<H: Host>(host: &mut H, pool_id: B256, order_id: B256) {
    let len = U256::from_be_bytes(host.get(SETTLE_ADDRESS, pool_orders_len_slot(pool_id)).0)
        .saturating_to::<u64>();
    for i in 0..len {
        let cur = host.get(SETTLE_ADDRESS, pool_orders_at_slot(pool_id, i));
        if cur == order_id {
            let last_idx = len - 1;
            if i != last_idx {
                let last = host.get(SETTLE_ADDRESS, pool_orders_at_slot(pool_id, last_idx));
                host.set(SETTLE_ADDRESS, pool_orders_at_slot(pool_id, i), last);
            }
            host.set(
                SETTLE_ADDRESS,
                pool_orders_at_slot(pool_id, last_idx),
                B256::ZERO,
            );
            host.set(
                SETTLE_ADDRESS,
                pool_orders_len_slot(pool_id),
                B256::from(encode_u256_word(U256::from(last_idx))),
            );
            return;
        }
    }
}

pub fn push_owner_order<H: Host>(host: &mut H, owner: Address, order_id: B256) {
    let len = U256::from_be_bytes(host.get(SETTLE_ADDRESS, owner_orders_len_slot(owner)).0)
        .saturating_to::<u64>();
    host.set(SETTLE_ADDRESS, owner_orders_at_slot(owner, len), order_id);
    host.set(
        SETTLE_ADDRESS,
        owner_orders_len_slot(owner),
        B256::from(encode_u256_word(U256::from(len + 1))),
    );
}

pub fn load_open_orders_ro<H: Host>(
    host: &mut ReadOnlyHost<'_, H>,
    owner: Address,
) -> Vec<B256> {
    let len = U256::from_be_bytes(host.get(SETTLE_ADDRESS, owner_orders_len_slot(owner)).0)
        .saturating_to::<u64>();
    let mut out = Vec::new();
    for i in 0..len {
        let id = host.get(SETTLE_ADDRESS, owner_orders_at_slot(owner, i));
        if let Some(o) = load_order_ro(host, id) {
            if o.status == OrderStatus::Open && !o.remaining.is_zero() {
                out.push(id);
            }
        }
    }
    out
}

pub fn is_halted_ro<H: Host>(host: &mut ReadOnlyHost<'_, H>, pool_id: B256) -> bool {
    !U256::from_be_bytes(host.get(SETTLE_ADDRESS, halt_slot(pool_id)).0).is_zero()
}

pub fn is_halted<H: Host>(host: &mut H, pool_id: B256) -> bool {
    !U256::from_be_bytes(host.get(SETTLE_ADDRESS, halt_slot(pool_id)).0).is_zero()
}

pub fn is_receipt_consumed_ro<H: Host>(host: &mut ReadOnlyHost<'_, H>, receipt_id: B256) -> bool {
    !U256::from_be_bytes(host.get(SETTLE_ADDRESS, receipt_slot(receipt_id)).0).is_zero()
}

/// Deterministic order ID derived from `(pool_id, owner, seq, salt)`.
pub fn derive_order_id(pool_id: B256, owner: Address, seq: u64, salt: B256) -> B256 {
    slot(
        b"dex.clob.v1.order_id",
        &[
            pool_id.as_slice(),
            owner.as_slice(),
            &seq.to_be_bytes(),
            salt.as_slice(),
        ],
    )
}
