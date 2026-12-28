// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Deterministic price-time priority CLOB matching engine over EVM storage.
//!
//! All fills, fees, refunds, and resting orders execute purely against EVM
//! storage slots in `0x...9999` with integer `U256`/`U512` arithmetic — zero
//! floating point, zero off-chain sequencer, 100% consensus-deterministic.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, Log, LogData, B256, U256};

use super::abi::{
    encode_address_word, encode_i32_word, encode_u256_word, encode_u64_word, mul_div_down,
    mul_div_up, price_x18_to_sqrt_price_x96, price_x18_to_tick, sqrt_price_x96_to_price_x18, topic,
    PoolKey,
};
use super::store::{
    credit_vault, debit_vault, derive_order_id, is_halted, load_market, load_market_ro, load_order,
    load_pool_orders, load_pool_orders_ro, push_owner_order, push_pool_order, remove_pool_order,
    save_market, save_order, MarketRecord, OrderRecord, OrderStatus, Side,
};
use super::{Error, Host, ReadOnlyHost, FEE_DENOM, MAX_BOOK_ORDERS, PRICE_SCALE, SETTLE_ADDRESS};

/// Result of placing a limit order on the CLOB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceOutcome {
    pub order_id: B256,
    pub filled: U256,
    pub remaining: U256,
}

/// Result of executing a taker swap against the CLOB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapOutcome {
    pub amount0_delta: i128,
    pub amount1_delta: i128,
    pub amount_out: U256,
}

/// Register a new CLOB market and emit the canonical `Initialize` event.
pub fn initialize_market<H: Host>(
    host: &mut H,
    caller: Address,
    key: PoolKey,
    sqrt_price_x96: U256,
) -> Result<(B256, i32), Error> {
    key.validate()?;
    let price_x18 = sqrt_price_x96_to_price_x18(sqrt_price_x96)?;
    let pool_id = key.pool_id();
    let existing = load_market(host, pool_id);
    if existing.is_active() {
        return Err(Error::MarketAlreadyExists);
    }
    let tick = price_x18_to_tick(price_x18);
    let rec = MarketRecord {
        status: MarketRecord::STATUS_ACTIVE,
        sqrt_price_x96,
        tick,
        currency0: key.currency0,
        currency1: key.currency1,
        fee: key.fee,
        tick_spacing: key.tick_spacing,
        creator: caller,
        order_seq: 0,
        total_locked: U256::ZERO,
    };
    save_market(host, pool_id, &rec);

    let mut data = Vec::with_capacity(5 * 32);
    data.extend_from_slice(&encode_u64_word(key.fee as u64));
    data.extend_from_slice(&encode_i32_word(key.tick_spacing));
    data.extend_from_slice(&encode_address_word(key.hooks));
    data.extend_from_slice(&encode_u256_word(sqrt_price_x96));
    data.extend_from_slice(&encode_i32_word(tick));
    if let Some(log_data) = LogData::new(
        vec![
            topic::initialize(),
            pool_id,
            B256::from(encode_address_word(key.currency0)),
            B256::from(encode_address_word(key.currency1)),
        ],
        Bytes::from(data),
    ) {
        host.log(Log {
            address: SETTLE_ADDRESS,
            data: log_data,
        });
    }
    Ok((pool_id, tick))
}

/// Place a limit order (`side`: Bid=0, Ask=1) at `price_x18` for `amount` base
/// units, matching crossing resting orders first in strict price-time priority
/// and resting any unfilled remainder on the book.
#[allow(clippy::too_many_arguments)]
pub fn place_order<H: Host>(
    host: &mut H,
    caller: Address,
    msg_value: U256,
    pool_id: B256,
    side: Side,
    price_x18: U256,
    amount: U256,
    tick_lower: i32,
    tick_upper: i32,
    salt: B256,
) -> Result<PlaceOutcome, Error> {
    if amount.is_zero() {
        return Err(Error::InvalidAmount);
    }
    if price_x18.is_zero() {
        return Err(Error::InvalidPrice);
    }
    if is_halted(host, pool_id) {
        return Err(Error::Halted);
    }
    let mut market = load_market(host, pool_id);
    if !market.is_active() {
        return Err(Error::MarketNotFound);
    }

    // Credit any native coin attached to this call into caller's native vault balance.
    if !msg_value.is_zero() {
        credit_vault(host, caller, Address::ZERO, msg_value)?;
    }

    // Escrow the maximum required input up front.
    let escrow_asset = match side {
        Side::Bid => market.currency1,
        Side::Ask => market.currency0,
    };
    let initial_escrow = match side {
        Side::Bid => mul_div_up(amount, price_x18, PRICE_SCALE)?,
        Side::Ask => amount,
    };
    debit_vault(host, caller, escrow_asset, initial_escrow)?;

    // Match deterministically against crossing resting orders.
    let mut opposing: Vec<OrderRecord> = load_pool_orders(host, pool_id)
        .into_iter()
        .filter(|o| o.side != side)
        .collect();
    match side {
        Side::Bid => opposing.sort_by(|a, b| a.price_x18.cmp(&b.price_x18).then(a.seq.cmp(&b.seq))),
        Side::Ask => opposing.sort_by(|a, b| b.price_x18.cmp(&a.price_x18).then(a.seq.cmp(&b.seq))),
    }

    let mut remaining = amount;
    let mut filled = U256::ZERO;
    let mut spent_quote = U256::ZERO;
    let mut last_exec_price: Option<U256> = None;

    for mut maker in opposing {
        if remaining.is_zero() {
            break;
        }
        let crosses = match side {
            Side::Bid => maker.price_x18 <= price_x18,
            Side::Ask => maker.price_x18 >= price_x18,
        };
        if !crosses {
            break;
        }
        let fill_base = remaining.min(maker.remaining);
        let exec_price = maker.price_x18;
        let gross_quote = mul_div_down(fill_base, exec_price, PRICE_SCALE)?;
        let fee_quote = mul_div_down(gross_quote, U256::from(market.fee), U256::from(FEE_DENOM))?;
        let net_quote = gross_quote.saturating_sub(fee_quote);

        match side {
            Side::Bid => {
                // Taker buys base (currency0), pays quote (currency1) from escrow.
                credit_vault(host, caller, market.currency0, fill_base)?;
                credit_vault(host, maker.owner, market.currency1, net_quote)?;
                spent_quote = spent_quote.checked_add(gross_quote).ok_or(Error::Overflow)?;
                maker.locked_amount = maker.locked_amount.saturating_sub(fill_base);
                market.total_locked = market.total_locked.saturating_sub(fill_base);
                emit_fill(host, pool_id, caller, fill_base);
            }
            Side::Ask => {
                // Taker sells base (currency0) from escrow, receives net quote (currency1).
                let maker_quote_used = maker.locked_amount.min(gross_quote);
                credit_vault(host, caller, market.currency1, net_quote)?;
                credit_vault(host, maker.owner, market.currency0, fill_base)?;
                maker.locked_amount = maker.locked_amount.saturating_sub(maker_quote_used);
                market.total_locked = market.total_locked.saturating_sub(maker_quote_used);
                emit_fill(host, pool_id, caller, net_quote);
            }
        }

        remaining = remaining.saturating_sub(fill_base);
        filled = filled.checked_add(fill_base).ok_or(Error::Overflow)?;
        maker.remaining = maker.remaining.saturating_sub(fill_base);
        last_exec_price = Some(exec_price);

        if maker.remaining.is_zero() {
            // Return any rounding dust remaining in maker's locked escrow.
            if !maker.locked_amount.is_zero() {
                let maker_asset = Address::from_slice(&maker.locked_asset.0[12..32]);
                credit_vault(host, maker.owner, maker_asset, maker.locked_amount)?;
                market.total_locked = market.total_locked.saturating_sub(maker.locked_amount);
                maker.locked_amount = U256::ZERO;
            }
            maker.status = OrderStatus::Filled;
            remove_pool_order(host, pool_id, maker.id);
        }
        save_order(host, &maker);
    }

    // Update spot price if any trade executed.
    if let Some(px) = last_exec_price {
        market.sqrt_price_x96 = price_x18_to_sqrt_price_x96(px)?;
        market.tick = price_x18_to_tick(px);
    }

    market.order_seq = market.order_seq.checked_add(1).ok_or(Error::Overflow)?;
    let seq = market.order_seq;
    let order_id = derive_order_id(pool_id, caller, seq, salt);

    let rest_locked = match side {
        Side::Bid => {
            let need_for_rest = if remaining.is_zero() {
                U256::ZERO
            } else {
                mul_div_up(remaining, price_x18, PRICE_SCALE)?
            };
            let refund = initial_escrow
                .saturating_sub(spent_quote)
                .saturating_sub(need_for_rest);
            if !refund.is_zero() {
                credit_vault(host, caller, market.currency1, refund)?;
            }
            need_for_rest
        }
        Side::Ask => remaining,
    };

    let status = if remaining.is_zero() {
        OrderStatus::Filled
    } else {
        let active_count = load_pool_orders(host, pool_id).len();
        if active_count >= MAX_BOOK_ORDERS {
            return Err(Error::BookFull);
        }
        market.total_locked = market
            .total_locked
            .checked_add(rest_locked)
            .ok_or(Error::Overflow)?;
        push_pool_order(host, pool_id, order_id);
        OrderStatus::Open
    };

    let rec = OrderRecord {
        id: order_id,
        owner: caller,
        pool_id,
        side,
        status,
        seq,
        price_x18,
        amount,
        remaining,
        locked_asset: B256::from(encode_address_word(escrow_asset)),
        locked_amount: rest_locked,
        tick_lower,
        tick_upper,
    };
    save_order(host, &rec);
    push_owner_order(host, caller, order_id);
    save_market(host, pool_id, &market);

    Ok(PlaceOutcome {
        order_id,
        filled,
        remaining,
    })
}

/// Cancel an open order owned by `caller`, unlocking its escrowed funds to vault balance.
pub fn cancel_order<H: Host>(host: &mut H, caller: Address, order_id: B256) -> Result<U256, Error> {
    let mut order = load_order(host, order_id).ok_or(Error::OrderNotFound)?;
    if order.owner != caller {
        return Err(Error::NotOrderOwner);
    }
    if order.status != OrderStatus::Open {
        return Err(Error::OrderNotOpen);
    }
    let unlocked = order.locked_amount;
    let asset = Address::from_slice(&order.locked_asset.0[12..32]);
    order.status = OrderStatus::Cancelled;
    order.remaining = U256::ZERO;
    order.locked_amount = U256::ZERO;
    save_order(host, &order);
    remove_pool_order(host, order.pool_id, order_id);

    let mut market = load_market(host, order.pool_id);
    if market.is_active() {
        market.total_locked = market.total_locked.saturating_sub(unlocked);
        save_market(host, order.pool_id, &market);
    }
    credit_vault(host, caller, asset, unlocked)?;
    Ok(unlocked)
}

/// Execute a deterministic taker swap against the on-chain CLOB book.
pub fn swap<H: Host>(
    host: &mut H,
    caller: Address,
    msg_value: U256,
    key: PoolKey,
    zero_for_one: bool,
    amount_in: U256,
    sqrt_price_limit_x96: U256,
) -> Result<SwapOutcome, Error> {
    if amount_in.is_zero() {
        return Err(Error::InvalidAmount);
    }
    let pool_id = key.pool_id();
    if is_halted(host, pool_id) {
        return Err(Error::Halted);
    }
    let mut market = load_market(host, pool_id);
    if !market.is_active() {
        return Err(Error::MarketNotFound);
    }

    if !msg_value.is_zero() {
        credit_vault(host, caller, Address::ZERO, msg_value)?;
    }

    let limit_price = if sqrt_price_limit_x96.is_zero() {
        None
    } else {
        Some(sqrt_price_x96_to_price_x18(sqrt_price_limit_x96)?)
    };

    let mut book = load_pool_orders(host, pool_id);
    if zero_for_one {
        // Selling currency0 (base) into resting BIDs (highest price first, then FIFO).
        book.retain(|o| o.side == Side::Bid);
        book.sort_by(|a, b| b.price_x18.cmp(&a.price_x18).then(a.seq.cmp(&b.seq)));
    } else {
        // Selling currency1 (quote) into resting ASKs (lowest price first, then FIFO).
        book.retain(|o| o.side == Side::Ask);
        book.sort_by(|a, b| a.price_x18.cmp(&b.price_x18).then(a.seq.cmp(&b.seq)));
    }

    let mut rem_in = amount_in;
    let mut total_in = U256::ZERO;
    let mut total_out = U256::ZERO;
    let mut last_px: Option<U256> = None;

    for mut maker in book {
        if rem_in.is_zero() {
            break;
        }
        if let Some(lim) = limit_price {
            let ok = if zero_for_one {
                maker.price_x18 >= lim
            } else {
                maker.price_x18 <= lim
            };
            if !ok {
                break;
            }
        }
        let (fill_in, fill_base, gross_out) = if zero_for_one {
            let fill_base = rem_in.min(maker.remaining);
            let quote = mul_div_down(fill_base, maker.price_x18, PRICE_SCALE)?;
            (fill_base, fill_base, quote)
        } else {
            let max_base_affordable = mul_div_down(rem_in, PRICE_SCALE, maker.price_x18)?;
            let fill_base = max_base_affordable.min(maker.remaining);
            if fill_base.is_zero() {
                continue;
            }
            let quote_spent = mul_div_up(fill_base, maker.price_x18, PRICE_SCALE)?.min(rem_in);
            (quote_spent, fill_base, fill_base)
        };
        if fill_base.is_zero() || gross_out.is_zero() {
            continue;
        }
        let fee = mul_div_down(gross_out, U256::from(market.fee), U256::from(FEE_DENOM))?;
        let net_out = gross_out.saturating_sub(fee);

        if zero_for_one {
            debit_vault(host, caller, market.currency0, fill_in)?;
            credit_vault(host, maker.owner, market.currency0, fill_base)?;
            credit_vault(host, caller, market.currency1, net_out)?;
            let used_lock = maker.locked_amount.min(gross_out);
            maker.locked_amount = maker.locked_amount.saturating_sub(used_lock);
            market.total_locked = market.total_locked.saturating_sub(used_lock);
        } else {
            debit_vault(host, caller, market.currency1, fill_in)?;
            credit_vault(host, maker.owner, market.currency1, fill_in)?;
            credit_vault(host, caller, market.currency0, net_out)?;
            maker.locked_amount = maker.locked_amount.saturating_sub(fill_base);
            market.total_locked = market.total_locked.saturating_sub(fill_base);
        }

        rem_in = rem_in.saturating_sub(fill_in);
        total_in = total_in.checked_add(fill_in).ok_or(Error::Overflow)?;
        total_out = total_out.checked_add(net_out).ok_or(Error::Overflow)?;
        maker.remaining = maker.remaining.saturating_sub(fill_base);
        last_px = Some(maker.price_x18);

        if maker.remaining.is_zero() {
            if !maker.locked_amount.is_zero() {
                let maker_asset = Address::from_slice(&maker.locked_asset.0[12..32]);
                credit_vault(host, maker.owner, maker_asset, maker.locked_amount)?;
                market.total_locked = market.total_locked.saturating_sub(maker.locked_amount);
                maker.locked_amount = U256::ZERO;
            }
            maker.status = OrderStatus::Filled;
            remove_pool_order(host, pool_id, maker.id);
        }
        save_order(host, &maker);
    }

    if let Some(px) = last_px {
        market.sqrt_price_x96 = price_x18_to_sqrt_price_x96(px)?;
        market.tick = price_x18_to_tick(px);
        save_market(host, pool_id, &market);
        emit_fill(host, pool_id, caller, total_out);
    }

    let in_i128 = i128::try_from(total_in).map_err(|_| Error::Overflow)?;
    let out_i128 = i128::try_from(total_out).map_err(|_| Error::Overflow)?;
    let (amount0_delta, amount1_delta) = if zero_for_one {
        (-in_i128, out_i128)
    } else {
        (out_i128, -in_i128)
    };
    Ok(SwapOutcome {
        amount0_delta,
        amount1_delta,
        amount_out: total_out,
    })
}

/// Strictly read-only quote walking the active CLOB book (or market spot fallback).
pub fn quote_exact_input_ro<H: Host>(
    host: &mut ReadOnlyHost<'_, H>,
    pool_id: B256,
    amount_in: U256,
    zero_for_one: bool,
) -> Result<U256, Error> {
    if amount_in.is_zero() {
        return Ok(U256::ZERO);
    }
    let market = load_market_ro(host, pool_id);
    if !market.is_active() {
        return Err(Error::MarketNotFound);
    }
    let mut book = load_pool_orders_ro(host, pool_id);
    if zero_for_one {
        book.retain(|o| o.side == Side::Bid);
        book.sort_by(|a, b| b.price_x18.cmp(&a.price_x18).then(a.seq.cmp(&b.seq)));
    } else {
        book.retain(|o| o.side == Side::Ask);
        book.sort_by(|a, b| a.price_x18.cmp(&b.price_x18).then(a.seq.cmp(&b.seq)));
    }

    if book.is_empty() {
        // Advisory fallback against registered spot price when book side is empty.
        let spot = sqrt_price_x96_to_price_x18(market.sqrt_price_x96)?;
        let gross = if zero_for_one {
            mul_div_down(amount_in, spot, PRICE_SCALE)?
        } else {
            mul_div_down(amount_in, PRICE_SCALE, spot)?
        };
        let fee = mul_div_down(gross, U256::from(market.fee), U256::from(FEE_DENOM))?;
        return Ok(gross.saturating_sub(fee));
    }

    let mut rem_in = amount_in;
    let mut total_out = U256::ZERO;
    for maker in book {
        if rem_in.is_zero() {
            break;
        }
        let (fill_in, gross_out) = if zero_for_one {
            let fill_base = rem_in.min(maker.remaining);
            let quote = mul_div_down(fill_base, maker.price_x18, PRICE_SCALE)?;
            (fill_base, quote)
        } else {
            let max_base = mul_div_down(rem_in, PRICE_SCALE, maker.price_x18)?;
            let fill_base = max_base.min(maker.remaining);
            if fill_base.is_zero() {
                continue;
            }
            let quote_used = mul_div_up(fill_base, maker.price_x18, PRICE_SCALE)?.min(rem_in);
            (quote_used, fill_base)
        };
        let fee = mul_div_down(gross_out, U256::from(market.fee), U256::from(FEE_DENOM))?;
        total_out = total_out
            .checked_add(gross_out.saturating_sub(fee))
            .ok_or(Error::Overflow)?;
        rem_in = rem_in.saturating_sub(fill_in);
    }
    Ok(total_out)
}

/// Read-only best bid, best ask, and `from_book` flag.
pub fn best_bid_ask_ro<H: Host>(
    host: &mut ReadOnlyHost<'_, H>,
    pool_id: B256,
) -> Result<(U256, U256, bool), Error> {
    let market = load_market_ro(host, pool_id);
    if !market.is_active() {
        return Err(Error::MarketNotFound);
    }
    let orders = load_pool_orders_ro(host, pool_id);
    let mut best_bid = U256::ZERO;
    let mut best_ask = U256::ZERO;
    for o in &orders {
        match o.side {
            Side::Bid if o.price_x18 > best_bid => best_bid = o.price_x18,
            Side::Ask if best_ask.is_zero() || o.price_x18 < best_ask => best_ask = o.price_x18,
            _ => {}
        }
    }
    Ok((best_bid, best_ask, !orders.is_empty()))
}

/// Read-only aggregated top-`max_levels` ask base depth and bid quote depth.
pub fn depth_ro<H: Host>(
    host: &mut ReadOnlyHost<'_, H>,
    pool_id: B256,
    max_levels: usize,
) -> Result<(U256, U256, bool), Error> {
    let market = load_market_ro(host, pool_id);
    if !market.is_active() {
        return Err(Error::MarketNotFound);
    }
    let orders = load_pool_orders_ro(host, pool_id);
    let levels = max_levels.clamp(1, MAX_BOOK_ORDERS);
    let mut ask_levels: BTreeMap<U256, U256> = BTreeMap::new();
    let mut bid_levels: BTreeMap<U256, U256> = BTreeMap::new();
    for o in &orders {
        match o.side {
            Side::Ask => {
                let entry = ask_levels.entry(o.price_x18).or_insert(U256::ZERO);
                *entry = entry.saturating_add(o.remaining);
            }
            Side::Bid => {
                let quote = mul_div_down(o.remaining, o.price_x18, PRICE_SCALE).unwrap_or(U256::ZERO);
                let entry = bid_levels.entry(o.price_x18).or_insert(U256::ZERO);
                *entry = entry.saturating_add(quote);
            }
        }
    }
    let base_depth = ask_levels
        .values()
        .take(levels)
        .fold(U256::ZERO, |acc, v| acc.saturating_add(*v));
    let quote_depth = bid_levels
        .values()
        .rev()
        .take(levels)
        .fold(U256::ZERO, |acc, v| acc.saturating_add(*v));
    Ok((base_depth, quote_depth, !orders.is_empty()))
}

fn emit_fill<H: Host>(host: &mut H, pool_id: B256, taker: Address, amount_out: U256) {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(&encode_u256_word(amount_out));
    data.extend_from_slice(&encode_u64_word(host.block_number()));
    if let Some(log_data) = LogData::new(
        vec![
            topic::dex_fill(),
            pool_id,
            B256::from(encode_address_word(taker)),
        ],
        Bytes::from(data),
    ) {
        host.log(Log {
            address: SETTLE_ADDRESS,
            data: log_data,
        });
    }
}
