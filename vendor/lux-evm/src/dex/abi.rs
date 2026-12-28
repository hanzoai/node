// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Canonical ABI selectors, encoding/decoding, and fixed-point price/tick math
//! for the LP-9999 leaderless DEX precompile suite.

use alloy_primitives::{keccak256, Address, B256, I256, U256, U512};

use super::{Error, MAX_FEE_PIPS, PRICE_SCALE};

/// Compute the 4-byte Solidity function selector (`keccak256(sig)[..4]`).
pub fn selector_of(sig: &str) -> u32 {
    let h = keccak256(sig.as_bytes());
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

/// Canonical 4-byte selectors across `0x9999`..`0x9996`.
pub mod sel {
    use super::selector_of;

    // 0x9999 Settle / PoolManager / CLOB Core
    pub const INITIALIZE: u32 = 0x6276_CBBE; // initialize((address,address,uint24,int24,address),uint160)
    pub const SWAP: u32 = 0xF3CD_914C; // swap((address,address,uint24,int24,address),(bool,int256,uint160),bytes)
    pub const MODIFY_LIQUIDITY: u32 = 0x5A6B_CFDA; // modifyLiquidity((address,address,uint24,int24,address),(int24,int24,int256,bytes32),bytes)
    pub const DONATE: u32 = 0x2342_66D7; // donate((address,address,uint24,int24,address),uint256,uint256,bytes)
    pub const DEPOSIT: u32 = 0x47E7_EF24; // deposit(address,uint256)
    pub const WITHDRAW: u32 = 0xF3FE_F3A3; // withdraw(address,uint256)
    pub const BALANCE_OF: u32 = 0xF788_8AEC; // balanceOf(address,address)
    pub const EXTSLOAD: u32 = 0x1E2E_AEAF; // extsload(bytes32)

    // Direct CLOB selectors on 0x9999
    pub fn create_market() -> u32 {
        selector_of("createMarket((address,address,uint24,int24,address),uint160)")
    }
    pub fn place_order() -> u32 {
        selector_of("placeOrder(bytes32,uint8,uint256,uint256)")
    }
    pub fn cancel_order() -> u32 {
        selector_of("cancelOrder(bytes32)")
    }

    // 0x9998 Quoter selectors
    pub fn quote_exact_input_single() -> u32 {
        selector_of("quoteExactInputSingle((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_exact_output_single() -> u32 {
        selector_of("quoteExactOutputSingle((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_exact_input() -> u32 {
        selector_of("quoteExactInput((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_exact_output() -> u32 {
        selector_of("quoteExactOutput((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_against_book() -> u32 {
        selector_of("quoteAgainstBook((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_with_depth() -> u32 {
        selector_of("quoteWithDepth((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_with_fees() -> u32 {
        selector_of("quoteWithFees((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_with_slippage() -> u32 {
        selector_of("quoteWithSlippage((address,address,uint24,int24,address),uint256,bool)")
    }
    pub fn quote_by_pool_id() -> u32 {
        selector_of("quote(bytes32,bool,uint256)")
    }

    // 0x9997 StateView selectors
    pub fn get_pool_id() -> u32 {
        selector_of("getPoolId((address,address,uint24,int24,address))")
    }
    pub fn get_pool() -> u32 {
        selector_of("getPool((address,address,uint24,int24,address))")
    }
    pub fn get_market() -> u32 {
        selector_of("getMarket(bytes32)")
    }
    pub fn get_slot0() -> u32 {
        selector_of("getSlot0(bytes32)")
    }
    pub fn get_liquidity() -> u32 {
        selector_of("getLiquidity(bytes32)")
    }
    pub fn get_best_bid_ask() -> u32 {
        selector_of("getBestBidAsk(bytes32)")
    }
    pub fn get_depth() -> u32 {
        selector_of("getDepth(bytes32,uint256)")
    }
    pub fn get_open_orders() -> u32 {
        selector_of("getOpenOrders(address)")
    }
    pub fn get_receipt_status() -> u32 {
        selector_of("getReceiptStatus(bytes32)")
    }
    pub fn get_halt_status() -> u32 {
        selector_of("getHaltStatus(bytes32)")
    }

    // 0x9996 PositionManager selectors
    pub const PM_LIFECYCLE_SIG: &str =
        "((address,address,uint24,int24,address),int24,int24,int256,bytes32,uint8)";
    pub fn positions_of() -> u32 {
        selector_of("positionsOf(address)")
    }
    pub fn position_info() -> u32 {
        selector_of("positionInfo(bytes32)")
    }
    pub fn get_order() -> u32 {
        selector_of("getOrder(bytes32)")
    }
    pub fn pm_mint() -> u32 {
        selector_of(&format!("mint{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_open_position() -> u32 {
        selector_of(&format!("openPosition{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_increase_liquidity() -> u32 {
        selector_of(&format!("increaseLiquidity{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_decrease_liquidity() -> u32 {
        selector_of(&format!("decreaseLiquidity{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_burn() -> u32 {
        selector_of(&format!("burn{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_close_position() -> u32 {
        selector_of(&format!("closePosition{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_place_limit() -> u32 {
        selector_of(&format!("placeLimit{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_cancel_limit() -> u32 {
        selector_of(&format!("cancelLimit{PM_LIFECYCLE_SIG}"))
    }
    pub fn pm_modify_position() -> u32 {
        selector_of(&format!("modifyPosition{PM_LIFECYCLE_SIG}"))
    }
}

/// Canonical event topic hashes emitted from `0x...9999`.
pub mod topic {
    use alloy_primitives::{keccak256, B256};

    pub fn initialize() -> B256 {
        keccak256(b"Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)")
    }

    pub fn dex_fill() -> B256 {
        keccak256(b"DEXFill(bytes32,address,uint256,uint256)")
    }
}

/// Canonical Uniswap V4 / LP-9999 PoolKey (5 ABI words = 160 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolKey {
    pub currency0: Address,
    pub currency1: Address,
    pub fee: u32,
    pub tick_spacing: i32,
    pub hooks: Address,
}

impl PoolKey {
    pub const ABI_LEN: usize = 160;

    /// Validate pool invariants (`currency0 < currency1`, fee <= 10%, tickSpacing > 0).
    pub fn validate(&self) -> Result<(), Error> {
        if self.currency0 >= self.currency1
            || self.fee > MAX_FEE_PIPS
            || self.tick_spacing <= 0
            || self.tick_spacing > 16_384
        {
            return Err(Error::InvalidPoolKey);
        }
        Ok(())
    }

    /// ABI-encode this key into 5 32-byte words.
    pub fn encode(&self) -> [u8; Self::ABI_LEN] {
        let mut buf = [0u8; Self::ABI_LEN];
        buf[12..32].copy_from_slice(self.currency0.as_slice());
        buf[44..64].copy_from_slice(self.currency1.as_slice());
        buf[92..96].copy_from_slice(&self.fee.to_be_bytes());
        buf[96..128].copy_from_slice(&encode_i32_word(self.tick_spacing));
        buf[140..160].copy_from_slice(self.hooks.as_slice());
        buf
    }

    /// Canonical pool identifier: `keccak256(abi.encode(PoolKey))`.
    pub fn pool_id(&self) -> B256 {
        keccak256(self.encode())
    }

    /// Decode a 5-word ABI-encoded `PoolKey` from `data[offset..offset + 160]`.
    pub fn decode(data: &[u8], offset: usize) -> Result<Self, Error> {
        if data.len() < offset + Self::ABI_LEN {
            return Err(Error::ShortInput);
        }
        Ok(Self {
            currency0: read_address(data, offset)?,
            currency1: read_address(data, offset + 32)?,
            fee: read_u24(data, offset + 64)?,
            tick_spacing: read_i24(data, offset + 96)?,
            hooks: read_address(data, offset + 128)?,
        })
    }
}

pub fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], Error> {
    if data.len() < offset + 32 {
        return Err(Error::ShortInput);
    }
    let mut w = [0u8; 32];
    w.copy_from_slice(&data[offset..offset + 32]);
    Ok(w)
}

pub fn read_b256(data: &[u8], offset: usize) -> Result<B256, Error> {
    Ok(B256::from(read_word(data, offset)?))
}

pub fn read_address(data: &[u8], offset: usize) -> Result<Address, Error> {
    let w = read_word(data, offset)?;
    Ok(Address::from_slice(&w[12..32]))
}

pub fn read_u256(data: &[u8], offset: usize) -> Result<U256, Error> {
    Ok(U256::from_be_bytes(read_word(data, offset)?))
}

pub fn read_i256(data: &[u8], offset: usize) -> Result<I256, Error> {
    Ok(I256::from_be_bytes(read_word(data, offset)?))
}

pub fn read_bool(data: &[u8], offset: usize) -> Result<bool, Error> {
    Ok(!read_u256(data, offset)?.is_zero())
}

pub fn read_u8(data: &[u8], offset: usize) -> Result<u8, Error> {
    let v = read_u256(data, offset)?;
    if v > U256::from(u8::MAX) {
        return Err(Error::InvalidSide);
    }
    Ok(v.to::<u8>())
}

pub fn read_u24(data: &[u8], offset: usize) -> Result<u32, Error> {
    let v = read_u256(data, offset)?;
    if v > U256::from(0x00ff_ffffu32) {
        return Err(Error::InvalidPoolKey);
    }
    Ok(v.to::<u32>())
}

pub fn read_i24(data: &[u8], offset: usize) -> Result<i32, Error> {
    let w = read_word(data, offset)?;
    let raw = i32::from_be_bytes([w[28], w[29], w[30], w[31]]);
    Ok(raw)
}

pub fn encode_address_word(addr: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr.as_slice());
    w
}

pub fn encode_u256_word(v: U256) -> [u8; 32] {
    v.to_be_bytes()
}

pub fn encode_u64_word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes()
}

pub fn encode_bool_word(v: bool) -> [u8; 32] {
    let mut w = [0u8; 32];
    if v {
        w[31] = 1;
    }
    w
}

pub fn encode_i32_word(v: i32) -> [u8; 32] {
    let fill = if v < 0 { 0xffu8 } else { 0x00u8 };
    let mut w = [fill; 32];
    w[28..32].copy_from_slice(&v.to_be_bytes());
    w
}

/// Encode a dynamic `bytes32[]` return value per Solidity ABI.
pub fn encode_bytes32_array(items: &[B256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + items.len() * 32);
    out.extend_from_slice(&encode_u64_word(32)); // offset
    out.extend_from_slice(&encode_u64_word(items.len() as u64));
    for item in items {
        out.extend_from_slice(item.as_slice());
    }
    out
}

/// Pack `(amount0, amount1)` as a Uniswap V4 `BalanceDelta` (`(amount0 << 128) | (amount1 & 0xfff..)`).
pub fn encode_balance_delta(amount0: i128, amount1: i128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&amount0.to_be_bytes());
    out[16..32].copy_from_slice(&amount1.to_be_bytes());
    out
}

/// Exact integer conversion: `price_x18 = floor(sqrt_price_x96^2 * 10^18 / 2^192)`.
pub fn sqrt_price_x96_to_price_x18(sqrt_price_x96: U256) -> Result<U256, Error> {
    if sqrt_price_x96.is_zero() {
        return Err(Error::InvalidPrice);
    }
    let s = U512::from(sqrt_price_x96);
    let sq = s.checked_mul(s).ok_or(Error::Overflow)?;
    let num = sq.checked_mul(U512::from(PRICE_SCALE)).ok_or(Error::Overflow)?;
    let shifted: U512 = num >> 192usize;
    if shifted > U512::from(U256::MAX) {
        return Err(Error::Overflow);
    }
    let limbs = shifted.as_limbs();
    let price = U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]]);
    Ok(price.max(U256::from(1u64)))
}

/// Exact integer conversion: `sqrt_price_x96 = isqrt(price_x18 * 2^192 / 10^18)`.
pub fn price_x18_to_sqrt_price_x96(price_x18: U256) -> Result<U256, Error> {
    if price_x18.is_zero() {
        return Err(Error::InvalidPrice);
    }
    let scaled: U512 = U512::from(price_x18) << 192usize;
    let q = scaled / U512::from(PRICE_SCALE);
    let root = isqrt_u512(q);
    let max_u160 = (U512::from(1u64) << 160) - U512::from(1u64);
    let clamped = root.min(max_u160).max(U512::from(1u64));
    let limbs = clamped.as_limbs();
    Ok(U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]]))
}

/// Deterministic integer tick approximation from `price_x18` (exact at tick 0 = 1e18).
/// Uses binary exponentiation of `1.0001` in 1e18 fixed point (zero floating point).
pub fn tick_to_price_x18(tick: i32) -> U256 {
    let clamped = tick.clamp(-887_272, 887_272);
    let abs_tick = clamped.unsigned_abs();
    // Base factor = 1.0001 * 1e18 = 1_000_100_000_000_000_000
    let mut base = U512::from(1_000_100_000_000_000_000u128);
    let mut acc = U512::from(PRICE_SCALE);
    let scale = U512::from(PRICE_SCALE);
    let mut exp = abs_tick;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) / scale;
            if acc.is_zero() {
                acc = U512::from(1u64);
            }
        }
        exp >>= 1;
        if exp > 0 {
            base = (base * base) / scale;
        }
    }
    let res = if clamped >= 0 {
        acc
    } else {
        (scale * scale) / acc.max(U512::from(1u64))
    };
    let max = U512::from(U256::MAX);
    let bounded = res.min(max).max(U512::from(1u64));
    let limbs = bounded.as_limbs();
    U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]])
}

/// Deterministic integer tick for `price_x18` via binary search over `tick_to_price_x18`.
pub fn price_x18_to_tick(price_x18: U256) -> i32 {
    if price_x18 == PRICE_SCALE {
        return 0;
    }
    let mut lo: i32 = -200_000;
    let mut hi: i32 = 200_000;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        if tick_to_price_x18(mid) <= price_x18 {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Exact integer `mul_div_down(a, b, denom)` using `U512`.
pub fn mul_div_down(a: U256, b: U256, denom: U256) -> Result<U256, Error> {
    if denom.is_zero() {
        return Err(Error::Overflow);
    }
    let prod = U512::from(a).checked_mul(U512::from(b)).ok_or(Error::Overflow)?;
    let q = prod / U512::from(denom);
    if q > U512::from(U256::MAX) {
        return Err(Error::Overflow);
    }
    let l = q.as_limbs();
    Ok(U256::from_limbs([l[0], l[1], l[2], l[3]]))
}

/// Exact integer `mul_div_up(a, b, denom)` using `U512`.
pub fn mul_div_up(a: U256, b: U256, denom: U256) -> Result<U256, Error> {
    if denom.is_zero() {
        return Err(Error::Overflow);
    }
    let prod = U512::from(a).checked_mul(U512::from(b)).ok_or(Error::Overflow)?;
    let d = U512::from(denom);
    let q = (prod + d - U512::from(1u64)) / d;
    if q > U512::from(U256::MAX) {
        return Err(Error::Overflow);
    }
    let l = q.as_limbs();
    Ok(U256::from_limbs([l[0], l[1], l[2], l[3]]))
}

fn isqrt_u512(n: U512) -> U512 {
    if n <= U512::from(1u64) {
        return n;
    }
    let bits = 512 - n.leading_zeros();
    let mut x: U512 = U512::from(1u64) << bits.div_ceil(2);
    loop {
        let next: U512 = (x + n / x) >> 1usize;
        if next >= x {
            return x;
        }
        x = next;
    }
}
