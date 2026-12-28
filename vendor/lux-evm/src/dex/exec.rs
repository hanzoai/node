// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Precompile ABI dispatchers for `0x...9999` (Settle), `0x...9998` (Quoter),
//! `0x...9997` (StateView), and `0x...9996` (PositionManager).

use alloy_primitives::{Address, B256, U256};

use super::abi::{
    encode_address_word, encode_balance_delta, encode_bool_word, encode_bytes32_array,
    encode_i32_word, encode_u256_word, encode_u64_word, read_address, read_b256, read_bool,
    read_i24, read_i256, read_u256, read_u8, sel, tick_to_price_x18, PoolKey,
};
use super::book::{
    best_bid_ask_ro, cancel_order, depth_ro, initialize_market, place_order, quote_exact_input_ro,
    swap,
};
use super::store::{
    credit_vault, debit_vault, get_vault_balance, is_halted_ro, is_receipt_consumed_ro,
    load_market_ro, load_open_orders_ro, load_order_ro, MarketRecord, OrderRecord, Side,
};
use super::{
    Error, Host, Outcome, ReadOnlyHost, POSITION_ADDRESS, QUOTER_ADDRESS, SETTLE_ADDRESS,
    VIEW_ADDRESS,
};

const GAS_VIEW: u64 = 800;
const GAS_QUOTER: u64 = 1_500;
const GAS_INIT: u64 = 50_000;
const GAS_PLACE: u64 = 35_000;
const GAS_CANCEL: u64 = 15_000;
const GAS_SWAP: u64 = 50_000;
const GAS_VAULT: u64 = 10_000;

fn charge(gas_limit: u64, cost: u64) -> Result<u64, Outcome> {
    if gas_limit < cost {
        return Err(Outcome {
            gas: 0,
            result: Err(Error::OutOfGas),
        });
    }
    Ok(gas_limit - cost)
}

fn require_writable(is_static: bool, gas_left: u64) -> Result<(), Outcome> {
    if is_static {
        return Err(Outcome {
            gas: gas_left,
            result: Err(Error::ReadOnly),
        });
    }
    Ok(())
}

macro_rules! charge_or_ret {
    ($limit:expr, $cost:expr) => {
        match charge($limit, $cost) {
            Ok(g) => g,
            Err(o) => return o,
        }
    };
}

macro_rules! writable_or_ret {
    ($is_static:expr, $gas:expr) => {
        if let Err(o) = require_writable($is_static, $gas) {
            return o;
        }
    };
}

/// Top-level precompile dispatcher for `0x...9996`..`0x...9999`.
#[allow(clippy::too_many_arguments)]
pub fn dispatch<H: Host>(
    host: &mut H,
    code_addr: Address,
    target_addr: Address,
    caller: Address,
    value: U256,
    input: &[u8],
    gas_limit: u64,
    is_static: bool,
) -> Outcome {
    if input.len() < 4 {
        return Outcome {
            gas: gas_limit,
            result: Err(Error::ShortInput),
        };
    }
    let selector = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let data = &input[4..];

    if code_addr == SETTLE_ADDRESS {
        if target_addr != SETTLE_ADDRESS {
            return Outcome {
                gas: gas_limit,
                result: Err(Error::WrongContext),
            };
        }
        run_settle(host, caller, value, selector, data, gas_limit, is_static)
    } else if code_addr == QUOTER_ADDRESS {
        let mut ro = ReadOnlyHost::new(host);
        run_quoter(&mut ro, selector, data, gas_limit)
    } else if code_addr == VIEW_ADDRESS {
        let mut ro = ReadOnlyHost::new(host);
        run_view(&mut ro, selector, data, gas_limit)
    } else if code_addr == POSITION_ADDRESS {
        run_position(host, caller, value, selector, data, gas_limit, is_static)
    } else {
        Outcome {
            gas: gas_limit,
            result: Err(Error::UnknownSelector),
        }
    }
}

fn run_settle<H: Host>(
    host: &mut H,
    caller: Address,
    value: U256,
    selector: u32,
    data: &[u8],
    gas_limit: u64,
    is_static: bool,
) -> Outcome {
    match selector {
        sel::INITIALIZE => {
            let gas = charge_or_ret!(gas_limit, GAS_INIT);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let key = PoolKey::decode(data, 0)?;
                let sqrt_px = read_u256(data, PoolKey::ABI_LEN)?;
                let (_, tick) = initialize_market(host, caller, key, sqrt_px)?;
                Ok(encode_i32_word(tick).to_vec())
            })();
            Outcome { gas, result: res }
        }
        s if s == sel::create_market() => {
            let gas = charge_or_ret!(gas_limit, GAS_INIT);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let key = PoolKey::decode(data, 0)?;
                let sqrt_px = read_u256(data, PoolKey::ABI_LEN)?;
                let (pool_id, tick) = initialize_market(host, caller, key, sqrt_px)?;
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(pool_id.as_slice());
                out.extend_from_slice(&encode_i32_word(tick));
                Ok(out)
            })();
            Outcome { gas, result: res }
        }
        s if s == sel::place_order() => {
            let gas = charge_or_ret!(gas_limit, GAS_PLACE);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let pool_id = read_b256(data, 0)?;
                let side = Side::from_u8(read_u8(data, 32)?)?;
                let price_x18 = read_u256(data, 64)?;
                let amount = read_u256(data, 96)?;
                let po = place_order(
                    host,
                    caller,
                    value,
                    pool_id,
                    side,
                    price_x18,
                    amount,
                    0,
                    0,
                    B256::ZERO,
                )?;
                let mut out = Vec::with_capacity(96);
                out.extend_from_slice(po.order_id.as_slice());
                out.extend_from_slice(&encode_u256_word(po.filled));
                out.extend_from_slice(&encode_u256_word(po.remaining));
                Ok(out)
            })();
            Outcome { gas, result: res }
        }
        s if s == sel::cancel_order() => {
            let gas = charge_or_ret!(gas_limit, GAS_CANCEL);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let order_id = read_b256(data, 0)?;
                let unlocked = cancel_order(host, caller, order_id)?;
                Ok(encode_u256_word(unlocked).to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::MODIFY_LIQUIDITY => {
            let gas = charge_or_ret!(gas_limit, GAS_PLACE);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let key = PoolKey::decode(data, 0)?;
                let tick_lower = read_i24(data, 160)?;
                let tick_upper = read_i24(data, 192)?;
                let delta = read_i256(data, 224)?;
                let salt = read_b256(data, 256)?;
                if delta.is_zero() {
                    return Err(Error::InvalidAmount);
                }
                if delta.is_negative() {
                    let unlocked = cancel_order(host, caller, salt)?;
                    let mut out = Vec::with_capacity(64);
                    out.extend_from_slice(salt.as_slice());
                    out.extend_from_slice(&encode_u256_word(unlocked));
                    Ok(out)
                } else {
                    let amt = delta.unsigned_abs();
                    let mid_tick = tick_lower.saturating_add(tick_upper) / 2;
                    let price_x18 = tick_to_price_x18(mid_tick);
                    let side = if tick_lower < 0 { Side::Bid } else { Side::Ask };
                    let po = place_order(
                        host,
                        caller,
                        value,
                        key.pool_id(),
                        side,
                        price_x18,
                        amt,
                        tick_lower,
                        tick_upper,
                        salt,
                    )?;
                    let mut out = Vec::with_capacity(64);
                    out.extend_from_slice(po.order_id.as_slice());
                    out.extend_from_slice(&encode_u256_word(po.remaining));
                    Ok(out)
                }
            })();
            Outcome { gas, result: res }
        }
        sel::SWAP => {
            let gas = charge_or_ret!(gas_limit, GAS_SWAP);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let key = PoolKey::decode(data, 0)?;
                let zero_for_one = read_bool(data, 160)?;
                let amount_spec = read_i256(data, 192)?;
                let sqrt_limit = read_u256(data, 224)?;
                if amount_spec.is_zero() {
                    return Err(Error::InvalidAmount);
                }
                let amount_in = amount_spec.unsigned_abs();
                let sw = swap(
                    host,
                    caller,
                    value,
                    key,
                    zero_for_one,
                    amount_in,
                    sqrt_limit,
                )?;
                Ok(encode_balance_delta(sw.amount0_delta, sw.amount1_delta).to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::DEPOSIT => {
            let gas = charge_or_ret!(gas_limit, GAS_VAULT);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let asset = read_address(data, 0)?;
                let req_amount = read_u256(data, 32)?;
                let credit = if asset == Address::ZERO {
                    if value.is_zero() {
                        return Err(Error::InvalidAmount);
                    }
                    if !req_amount.is_zero() && req_amount != value {
                        return Err(Error::InvalidAmount);
                    }
                    value
                } else {
                    if req_amount.is_zero() {
                        return Err(Error::InvalidAmount);
                    }
                    req_amount
                };
                credit_vault(host, caller, asset, credit)?;
                Ok(encode_u256_word(credit).to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::WITHDRAW => {
            let gas = charge_or_ret!(gas_limit, GAS_VAULT);
            writable_or_ret!(is_static, gas);
            let res = (|| {
                let asset = read_address(data, 0)?;
                let want = read_u256(data, 32)?;
                let avail = get_vault_balance(host, caller, asset);
                let realized = want.min(avail);
                if !realized.is_zero() {
                    debit_vault(host, caller, asset, realized)?;
                    if asset == Address::ZERO
                        && !host.transfer_native(SETTLE_ADDRESS, caller, realized)
                    {
                        return Err(Error::InsufficientBalance);
                    }
                }
                Ok(encode_u256_word(realized).to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::BALANCE_OF => {
            let gas = charge_or_ret!(gas_limit, GAS_VIEW);
            let res = (|| {
                let owner = read_address(data, 0)?;
                let asset = read_address(data, 32)?;
                let bal = get_vault_balance(host, owner, asset);
                Ok(encode_u256_word(bal).to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::EXTSLOAD => {
            let gas = charge_or_ret!(gas_limit, GAS_VIEW);
            let res = (|| {
                let slot = read_b256(data, 0)?;
                Ok(host.get(SETTLE_ADDRESS, slot).0.to_vec())
            })();
            Outcome { gas, result: res }
        }
        sel::DONATE => {
            let gas = charge_or_ret!(gas_limit, GAS_VIEW);
            Outcome {
                gas,
                result: Err(Error::Unsupported),
            }
        }
        _ => Outcome {
            gas: gas_limit,
            result: Err(Error::UnknownSelector),
        },
    }
}

fn run_quoter<H: Host>(
    ro: &mut ReadOnlyHost<'_, H>,
    selector: u32,
    data: &[u8],
    gas_limit: u64,
) -> Outcome {
    let gas = match charge(gas_limit, GAS_QUOTER) {
        Ok(g) => g,
        Err(o) => return o,
    };
    let is_poolkey_quote = selector == sel::quote_exact_input_single()
        || selector == sel::quote_exact_output_single()
        || selector == sel::quote_exact_input()
        || selector == sel::quote_exact_output()
        || selector == sel::quote_against_book()
        || selector == sel::quote_with_depth()
        || selector == sel::quote_with_fees()
        || selector == sel::quote_with_slippage();

    let res = if is_poolkey_quote {
        (|| {
            let key = PoolKey::decode(data, 0)?;
            let amount = read_u256(data, PoolKey::ABI_LEN)?;
            let zero_for_one = read_bool(data, PoolKey::ABI_LEN + 32)?;
            let out = quote_exact_input_ro(ro, key.pool_id(), amount, zero_for_one)?;
            Ok(encode_u256_word(out).to_vec())
        })()
    } else if selector == sel::quote_by_pool_id() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            let zero_for_one = read_bool(data, 32)?;
            let amount = read_u256(data, 64)?;
            let out = quote_exact_input_ro(ro, pool_id, amount, zero_for_one)?;
            Ok(encode_u256_word(out).to_vec())
        })()
    } else {
        Err(Error::UnknownSelector)
    };
    Outcome { gas, result: res }
}

fn run_view<H: Host>(
    ro: &mut ReadOnlyHost<'_, H>,
    selector: u32,
    data: &[u8],
    gas_limit: u64,
) -> Outcome {
    let gas = match charge(gas_limit, GAS_VIEW) {
        Ok(g) => g,
        Err(o) => return o,
    };
    let res = if selector == sel::get_pool_id() {
        (|| {
            let key = PoolKey::decode(data, 0)?;
            Ok(key.pool_id().0.to_vec())
        })()
    } else if selector == sel::get_market() || selector == sel::get_pool() {
        (|| {
            let pool_id = if selector == sel::get_market() {
                read_b256(data, 0)?
            } else {
                PoolKey::decode(data, 0)?.pool_id()
            };
            let m = load_market_ro(ro, pool_id);
            if !m.is_active() {
                return Err(Error::MarketNotFound);
            }
            Ok(encode_market_record(&m))
        })()
    } else if selector == sel::get_slot0() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            let m = load_market_ro(ro, pool_id);
            if !m.is_active() {
                return Err(Error::MarketNotFound);
            }
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&encode_u256_word(m.sqrt_price_x96));
            out.extend_from_slice(&encode_i32_word(m.tick));
            Ok(out)
        })()
    } else if selector == sel::get_liquidity() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            let m = load_market_ro(ro, pool_id);
            if !m.is_active() {
                return Err(Error::MarketNotFound);
            }
            Ok(encode_u256_word(m.total_locked).to_vec())
        })()
    } else if selector == sel::get_best_bid_ask() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            let (bid, ask, from_book) = best_bid_ask_ro(ro, pool_id)?;
            let mut out = Vec::with_capacity(96);
            out.extend_from_slice(&encode_u256_word(bid));
            out.extend_from_slice(&encode_u256_word(ask));
            out.extend_from_slice(&encode_bool_word(from_book));
            Ok(out)
        })()
    } else if selector == sel::get_depth() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            let levels = read_u256(data, 32)?.saturating_to::<usize>();
            let (base, quote, from_book) = depth_ro(ro, pool_id, levels)?;
            let mut out = Vec::with_capacity(96);
            out.extend_from_slice(&encode_u256_word(base));
            out.extend_from_slice(&encode_u256_word(quote));
            out.extend_from_slice(&encode_bool_word(from_book));
            Ok(out)
        })()
    } else if selector == sel::get_open_orders() {
        (|| {
            let owner = read_address(data, 0)?;
            let ids = load_open_orders_ro(ro, owner);
            Ok(encode_bytes32_array(&ids))
        })()
    } else if selector == sel::get_receipt_status() {
        (|| {
            let receipt_id = read_b256(data, 0)?;
            Ok(encode_bool_word(is_receipt_consumed_ro(ro, receipt_id)).to_vec())
        })()
    } else if selector == sel::get_halt_status() {
        (|| {
            let pool_id = read_b256(data, 0)?;
            Ok(encode_bool_word(is_halted_ro(ro, pool_id)).to_vec())
        })()
    } else {
        Err(Error::UnknownSelector)
    };
    Outcome { gas, result: res }
}

fn run_position<H: Host>(
    host: &mut H,
    caller: Address,
    value: U256,
    selector: u32,
    data: &[u8],
    gas_limit: u64,
    is_static: bool,
) -> Outcome {
    if selector == sel::positions_of() || selector == sel::get_open_orders() {
        let gas = match charge(gas_limit, GAS_VIEW) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut ro = ReadOnlyHost::new(host);
        let res = (|| {
            let owner = read_address(data, 0)?;
            let ids = load_open_orders_ro(&mut ro, owner);
            Ok(encode_bytes32_array(&ids))
        })();
        return Outcome { gas, result: res };
    }
    if selector == sel::position_info() {
        let gas = match charge(gas_limit, GAS_VIEW) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut ro = ReadOnlyHost::new(host);
        let res = (|| {
            let id = read_b256(data, 0)?;
            let o = load_order_ro(&mut ro, id).ok_or(Error::OrderNotFound)?;
            Ok(encode_position_info(&o))
        })();
        return Outcome { gas, result: res };
    }
    if selector == sel::get_order() {
        let gas = match charge(gas_limit, GAS_VIEW) {
            Ok(g) => g,
            Err(o) => return o,
        };
        let mut ro = ReadOnlyHost::new(host);
        let res = (|| {
            let id = read_b256(data, 0)?;
            let o = load_order_ro(&mut ro, id).ok_or(Error::OrderNotFound)?;
            Ok(encode_order_detail(&o))
        })();
        return Outcome { gas, result: res };
    }

    let is_add = selector == sel::pm_mint()
        || selector == sel::pm_open_position()
        || selector == sel::pm_increase_liquidity()
        || selector == sel::pm_place_limit();
    let is_remove = selector == sel::pm_decrease_liquidity()
        || selector == sel::pm_burn()
        || selector == sel::pm_close_position()
        || selector == sel::pm_cancel_limit();
    let is_modify = selector == sel::pm_modify_position();
    if !is_add && !is_remove && !is_modify {
        return Outcome {
            gas: gas_limit,
            result: Err(Error::UnknownSelector),
        };
    }

    let gas = match charge(gas_limit, if is_remove { GAS_CANCEL } else { GAS_PLACE }) {
        Ok(g) => g,
        Err(o) => return o,
    };
    if let Err(o) = require_writable(is_static, gas) {
        return o;
    }
    let res = (|| {
        let key = PoolKey::decode(data, 0)?;
        let tick_lower = read_i24(data, 160)?;
        let tick_upper = read_i24(data, 192)?;
        let liq = read_i256(data, 224)?;
        let salt = read_b256(data, 256)?;
        let side = Side::from_u8(read_u8(data, 288)?)?;

        let do_cancel = is_remove || (is_modify && liq.is_negative());
        if do_cancel {
            let unlocked = cancel_order(host, caller, salt)?;
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(salt.as_slice());
            out.extend_from_slice(&encode_u256_word(unlocked));
            Ok(out)
        } else {
            if liq.is_zero() {
                return Err(Error::InvalidAmount);
            }
            let mid_tick = tick_lower.saturating_add(tick_upper) / 2;
            let price_x18 = tick_to_price_x18(mid_tick);
            let po = place_order(
                host,
                caller,
                value,
                key.pool_id(),
                side,
                price_x18,
                liq.unsigned_abs(),
                tick_lower,
                tick_upper,
                salt,
            )?;
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(po.order_id.as_slice());
            out.extend_from_slice(&encode_u256_word(po.remaining));
            Ok(out)
        }
    })();
    Outcome { gas, result: res }
}

fn encode_market_record(m: &MarketRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 32);
    out.extend_from_slice(&encode_u64_word(m.status as u64));
    out.extend_from_slice(&encode_u256_word(m.sqrt_price_x96));
    out.extend_from_slice(&encode_i32_word(m.tick));
    out.extend_from_slice(&encode_address_word(m.currency0));
    out.extend_from_slice(&encode_address_word(m.currency1));
    out.extend_from_slice(&encode_u64_word(m.fee as u64));
    out.extend_from_slice(&encode_i32_word(m.tick_spacing));
    out.extend_from_slice(&encode_address_word(m.creator));
    out
}

fn encode_position_info(o: &OrderRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 32);
    out.extend_from_slice(&encode_address_word(o.owner));
    out.extend_from_slice(o.pool_id.as_slice());
    out.extend_from_slice(&encode_u64_word(o.side as u64));
    out.extend_from_slice(o.locked_asset.as_slice());
    out.extend_from_slice(&encode_u256_word(o.locked_amount));
    out.extend_from_slice(&encode_i32_word(o.tick_lower));
    out.extend_from_slice(&encode_i32_word(o.tick_upper));
    out.extend_from_slice(&encode_u64_word(o.status as u64));
    out
}

fn encode_order_detail(o: &OrderRecord) -> Vec<u8> {
    let filled = o.amount.saturating_sub(o.remaining);
    let mut out = Vec::with_capacity(7 * 32);
    out.extend_from_slice(&encode_address_word(o.owner));
    out.extend_from_slice(o.pool_id.as_slice());
    out.extend_from_slice(&encode_u64_word(o.side as u64));
    out.extend_from_slice(&encode_u256_word(o.price_x18));
    out.extend_from_slice(&encode_u256_word(o.amount));
    out.extend_from_slice(&encode_u256_word(filled));
    out.extend_from_slice(&encode_u64_word(o.status as u64));
    out
}
