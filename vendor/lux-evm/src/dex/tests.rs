// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

use std::collections::BTreeMap;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_primitives::{address, Address, Bytes, Log, Signature, TxKind, B256, I256, U256};

use crate::block::{self, Env};
use crate::dex::abi::{
    encode_address_word, encode_bool_word, encode_i32_word, encode_u256_word,
    price_x18_to_sqrt_price_x96, read_address, read_b256, read_bool, read_i24, read_u256, sel,
    selector_of, sqrt_price_x96_to_price_x18, PoolKey,
};
use crate::dex::{
    self, Error, Host, POSITION_ADDRESS, PRICE_SCALE, QUOTER_ADDRESS, SETTLE_ADDRESS, VIEW_ADDRESS,
};
use crate::genesis::{self, Alloc, Genesis};
use crate::pq_tx::LuxTx;

#[derive(Default)]
struct MemHost {
    storage: BTreeMap<(Address, B256), B256>,
    balances: BTreeMap<Address, U256>,
    logs: Vec<Log>,
    timestamp: u64,
    block_number: u64,
}

impl Host for MemHost {
    fn get(&mut self, who: Address, key: B256) -> B256 {
        self.storage.get(&(who, key)).copied().unwrap_or(B256::ZERO)
    }

    fn set(&mut self, who: Address, key: B256, value: B256) {
        self.storage.insert((who, key), value);
    }

    fn transfer_native(&mut self, from: Address, to: Address, amount: U256) -> bool {
        let have = self.balances.get(&from).copied().unwrap_or(U256::ZERO);
        if have < amount {
            return false;
        }
        self.balances.insert(from, have - amount);
        let dst = self.balances.get(&to).copied().unwrap_or(U256::ZERO);
        self.balances.insert(to, dst.saturating_add(amount));
        true
    }

    fn timestamp(&self) -> u64 {
        self.timestamp
    }

    fn block_number(&self) -> u64 {
        self.block_number
    }

    fn log(&mut self, log: Log) {
        self.logs.push(log);
    }
}

fn call_data(selector: u32, words: &[[u8; 32]]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + words.len() * 32);
    buf.extend_from_slice(&selector.to_be_bytes());
    for w in words {
        buf.extend_from_slice(w);
    }
    buf
}

fn pool_key_words(k: &PoolKey) -> [[u8; 32]; 5] {
    let raw = k.encode();
    let mut out = [[0u8; 32]; 5];
    for i in 0..5 {
        out[i].copy_from_slice(&raw[i * 32..(i + 1) * 32]);
    }
    out
}

fn sample_key() -> PoolKey {
    PoolKey {
        currency0: Address::ZERO, // native LUX
        currency1: address!("0x0000000000000000000000000000000000000001"), // USDC
        fee: 3_000,               // 0.30%
        tick_spacing: 60,
        hooks: Address::ZERO,
    }
}

#[test]
fn canonical_v4_selectors_match_keccak256() {
    assert_eq!(
        sel::INITIALIZE,
        selector_of("initialize((address,address,uint24,int24,address),uint160)")
    );
    assert_eq!(
        sel::SWAP,
        selector_of(
            "swap((address,address,uint24,int24,address),(bool,int256,uint160),bytes)"
        )
    );
    assert_eq!(
        sel::MODIFY_LIQUIDITY,
        selector_of(
            "modifyLiquidity((address,address,uint24,int24,address),(int24,int24,int256,bytes32),bytes)"
        )
    );
    assert_eq!(
        sel::DONATE,
        selector_of("donate((address,address,uint24,int24,address),uint256,uint256,bytes)")
    );
    assert_eq!(sel::DEPOSIT, selector_of("deposit(address,uint256)"));
    assert_eq!(sel::WITHDRAW, selector_of("withdraw(address,uint256)"));
    assert_eq!(sel::BALANCE_OF, selector_of("balanceOf(address,address)"));
    assert_eq!(sel::EXTSLOAD, selector_of("extsload(bytes32)"));
}

#[test]
fn price_sqrt_roundtrip_is_deterministic_and_accurate() {
    let p = U256::from(2_500_000_000_000_000_000u128); // 2.5e18
    let sq = price_x18_to_sqrt_price_x96(p).expect("sqrt");
    let back = sqrt_price_x96_to_price_x18(sq).expect("back");
    let diff = if back > p { back - p } else { p - back };
    assert!(diff <= U256::from(10u64), "price roundtrip drift {diff}");
}

#[test]
fn clob_lifecycle_create_place_quote_match_view_position_cancel() {
    let mut host = MemHost {
        timestamp: 1_780_000_000,
        block_number: 10,
        ..Default::default()
    };
    let maker_a = address!("0x1111111111111111111111111111111111111111");
    let maker_b = address!("0x2222222222222222222222222222222222222222");
    let taker = address!("0x3333333333333333333333333333333333333333");
    let key = sample_key();
    let pool_id = key.pool_id();
    let p2 = U256::from(2u64) * PRICE_SCALE; // 2.0 USDC per LUX
    let sqrt_p2 = price_x18_to_sqrt_price_x96(p2).unwrap();

    // 1. Create market on 0x9999
    let mut init_words = pool_key_words(&key).to_vec();
    init_words.push(encode_u256_word(sqrt_p2));
    let out = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_a,
        U256::ZERO,
        &call_data(sel::create_market(), &init_words),
        1_000_000,
        false,
    );
    let init_bytes = out.result.expect("createMarket");
    assert_eq!(read_b256(&init_bytes, 0).unwrap(), pool_id);
    assert!(read_i24(&init_bytes, 32).unwrap() > 0);
    assert_eq!(host.logs.len(), 1, "Initialize event emitted");

    // 2. Query getMarket + getPoolId on 0x9997
    let gm = dex::run(
        &mut host,
        VIEW_ADDRESS,
        VIEW_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::get_market(), &[pool_id.0]),
        100_000,
        true,
    )
    .result
    .expect("getMarket");
    assert_eq!(read_u256(&gm, 0).unwrap(), U256::from(1u64));
    assert_eq!(read_address(&gm, 96).unwrap(), key.currency0);
    assert_eq!(read_address(&gm, 128).unwrap(), key.currency1);

    // 3. Deposit collateral for maker_a (10 LUX native), maker_b (50 USDC), taker (20 USDC)
    let ten = U256::from(10u64) * PRICE_SCALE;
    let fifty = U256::from(50u64) * PRICE_SCALE;
    let twenty = U256::from(20u64) * PRICE_SCALE;
    host.balances.insert(SETTLE_ADDRESS, ten);
    dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_a,
        ten,
        &call_data(
            sel::DEPOSIT,
            &[encode_address_word(key.currency0), encode_u256_word(ten)],
        ),
        100_000,
        false,
    )
    .result
    .expect("deposit native");
    dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_b,
        U256::ZERO,
        &call_data(
            sel::DEPOSIT,
            &[encode_address_word(key.currency1), encode_u256_word(fifty)],
        ),
        100_000,
        false,
    )
    .result
    .expect("deposit quote maker_b");
    dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(
            sel::DEPOSIT,
            &[encode_address_word(key.currency1), encode_u256_word(twenty)],
        ),
        100_000,
        false,
    )
    .result
    .expect("deposit quote taker");

    // 4. Maker A places ASK: sell 10 LUX @ 2.0 USDC; Maker B places BID: buy 10 LUX @ 1.8 USDC
    let p_ask = U256::from(2u64) * PRICE_SCALE;
    let p_bid = U256::from(1_800_000_000_000_000_000u128);
    let ask_res = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_a,
        U256::ZERO,
        &call_data(
            sel::place_order(),
            &[
                pool_id.0,
                encode_u256_word(U256::from(1u64)), // Ask
                encode_u256_word(p_ask),
                encode_u256_word(ten),
            ],
        ),
        500_000,
        false,
    )
    .result
    .expect("place ask");
    let ask_id = read_b256(&ask_res, 0).unwrap();
    assert_eq!(read_u256(&ask_res, 32).unwrap(), U256::ZERO);
    assert_eq!(read_u256(&ask_res, 64).unwrap(), ten);

    let bid_res = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_b,
        U256::ZERO,
        &call_data(
            sel::place_order(),
            &[
                pool_id.0,
                encode_u256_word(U256::from(0u64)), // Bid
                encode_u256_word(p_bid),
                encode_u256_word(ten),
            ],
        ),
        500_000,
        false,
    )
    .result
    .expect("place bid");
    let bid_id = read_b256(&bid_res, 0).unwrap();

    // 5. Query 0x9997 getBestBidAsk + getDepth, and 0x9996 positionsOf + getOrder
    let bba = dex::run(
        &mut host,
        VIEW_ADDRESS,
        VIEW_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::get_best_bid_ask(), &[pool_id.0]),
        100_000,
        true,
    )
    .result
    .expect("bestBidAsk");
    assert_eq!(read_u256(&bba, 0).unwrap(), p_bid);
    assert_eq!(read_u256(&bba, 32).unwrap(), p_ask);
    assert!(read_bool(&bba, 64).unwrap());

    let depth = dex::run(
        &mut host,
        VIEW_ADDRESS,
        VIEW_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::get_depth(), &[pool_id.0, encode_u256_word(U256::from(5u64))]),
        100_000,
        true,
    )
    .result
    .expect("depth");
    assert_eq!(read_u256(&depth, 0).unwrap(), ten); // 10 LUX ask base depth
    assert_eq!(
        read_u256(&depth, 32).unwrap(),
        U256::from(18u64) * PRICE_SCALE
    ); // 18 USDC bid quote depth
    assert!(read_bool(&depth, 64).unwrap());

    let pos = dex::run(
        &mut host,
        POSITION_ADDRESS,
        POSITION_ADDRESS,
        maker_a,
        U256::ZERO,
        &call_data(sel::positions_of(), &[encode_address_word(maker_a)]),
        100_000,
        true,
    )
    .result
    .expect("positionsOf");
    assert_eq!(read_u256(&pos, 32).unwrap(), U256::from(1u64));
    assert_eq!(read_b256(&pos, 64).unwrap(), ask_id);

    let ord = dex::run(
        &mut host,
        POSITION_ADDRESS,
        POSITION_ADDRESS,
        maker_a,
        U256::ZERO,
        &call_data(sel::get_order(), &[ask_id.0]),
        100_000,
        true,
    )
    .result
    .expect("getOrder");
    assert_eq!(read_address(&ord, 0).unwrap(), maker_a);
    assert_eq!(read_u256(&ord, 96).unwrap(), p_ask);
    assert_eq!(read_u256(&ord, 128).unwrap(), ten);
    assert_eq!(read_u256(&ord, 160).unwrap(), U256::ZERO); // filled = 0
    assert_eq!(read_u256(&ord, 192).unwrap(), U256::from(1u64)); // Open

    // 6. Quote 10 USDC -> LUX via 0x9998 (even with is_static=false, storage MUST NOT change)
    let storage_before = host.storage.clone();
    let ten_usdc = U256::from(10u64) * PRICE_SCALE;
    let mut q_words = pool_key_words(&key).to_vec();
    q_words.push(encode_u256_word(ten_usdc));
    q_words.push(encode_bool_word(false)); // oneForZero: spend USDC, buy LUX
    let quoted = dex::run(
        &mut host,
        QUOTER_ADDRESS,
        QUOTER_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::quote_exact_input_single(), &q_words),
        100_000,
        false,
    )
    .result
    .expect("quote");
    assert_eq!(host.storage, storage_before, "quoter is structurally read-only");
    // 10 USDC @ 2.0 = 5 LUX gross, minus 0.30% fee = 4.985 LUX
    let want_out = U256::from(4_985_000_000_000_000_000u128);
    assert_eq!(read_u256(&quoted, 0).unwrap(), want_out);

    // 7. Execute taker swap on 0x9999 for 10 USDC -> LUX
    let mut sw_words = pool_key_words(&key).to_vec();
    sw_words.push(encode_bool_word(false)); // zeroForOne = false
    sw_words.push(I256::try_from(ten_usdc).unwrap().to_be_bytes());
    sw_words.push(encode_u256_word(U256::ZERO)); // no limit
    let sw_out = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::SWAP, &sw_words),
        500_000,
        false,
    )
    .result
    .expect("swap");
    assert_eq!(sw_out.len(), 32);

    // Taker received exact quoted 4.985 LUX in vault; Maker A received 10 USDC!
    let taker_lux = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(
            sel::BALANCE_OF,
            &[encode_address_word(taker), encode_address_word(key.currency0)],
        ),
        100_000,
        true,
    )
    .result
    .expect("balanceOf");
    assert_eq!(read_u256(&taker_lux, 0).unwrap(), want_out);

    let maker_usdc = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_a,
        U256::ZERO,
        &call_data(
            sel::BALANCE_OF,
            &[
                encode_address_word(maker_a),
                encode_address_word(key.currency1),
            ],
        ),
        100_000,
        true,
    )
    .result
    .expect("balanceOf");
    assert_eq!(read_u256(&maker_usdc, 0).unwrap(), ten_usdc);

    // 8. Cancel maker_b's open bid; verify non-owner cancel rejected & owner cancel succeeds
    let bad_cancel = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        taker,
        U256::ZERO,
        &call_data(sel::cancel_order(), &[bid_id.0]),
        100_000,
        false,
    );
    assert_eq!(bad_cancel.result, Err(Error::NotOrderOwner));

    let ok_cancel = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        maker_b,
        U256::ZERO,
        &call_data(sel::cancel_order(), &[bid_id.0]),
        100_000,
        false,
    )
    .result
    .expect("cancel");
    assert_eq!(
        read_u256(&ok_cancel, 0).unwrap(),
        U256::from(18u64) * PRICE_SCALE
    );
}

#[test]
fn delegatecall_and_static_writes_are_rejected() {
    let mut host = MemHost::default();
    let other = address!("0x4444444444444444444444444444444444444444");
    let key = sample_key();
    let mut init_words = pool_key_words(&key).to_vec();
    init_words.push(encode_u256_word(
        price_x18_to_sqrt_price_x96(PRICE_SCALE).unwrap(),
    ));
    let input = call_data(sel::INITIALIZE, &init_words);

    // DELEGATECALL: code_addr == 0x9999 but target_addr != 0x9999
    let del = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        other,
        other,
        U256::ZERO,
        &input,
        200_000,
        false,
    );
    assert_eq!(del.result, Err(Error::WrongContext));

    // STATICCALL write: is_static == true
    let stat = dex::run(
        &mut host,
        SETTLE_ADDRESS,
        SETTLE_ADDRESS,
        other,
        U256::ZERO,
        &input,
        200_000,
        true,
    );
    assert_eq!(stat.result, Err(Error::ReadOnly));
}

#[test]
fn evm_block_execution_is_leaderless_and_produces_identical_state_roots() {
    let key = k256::ecdsa::SigningKey::from_bytes(&[0x55u8; 32].into()).expect("key");
    let sender = {
        let pk = key.verifying_key().to_encoded_point(false);
        let h = alloy_primitives::keccak256(&pk.as_bytes()[1..]);
        Address::from_slice(&h[12..])
    };
    let sign = |nonce: u64, env: &Env, to: Address, value: U256, input: Vec<u8>| -> LuxTx {
        let tx = TxEip1559 {
            chain_id: env.chain_id,
            nonce,
            gas_limit: 500_000,
            max_fee_per_gas: env.base_fee as u128 + 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(to),
            value,
            input: Bytes::from(input),
            access_list: Default::default(),
        };
        let (sig, rec) = key
            .sign_prehash_recoverable(tx.signature_hash().as_slice())
            .expect("sign");
        let sig = Signature::from_scalars_and_parity(
            B256::from_slice(&sig.r().to_bytes()),
            B256::from_slice(&sig.s().to_bytes()),
            rec.is_y_odd(),
        );
        LuxTx::Ethereum(TxEnvelope::Eip1559(tx.into_signed(sig)))
    };

    let g = Genesis {
        alloc: vec![(sender, Alloc::funded(U256::from(100u64) * PRICE_SCALE))],
        ..genesis::localnet()
    };
    let mut world_a = g.world();
    let mut world_b = g.world();
    let env = Env {
        number: 1,
        timestamp: g.timestamp + 2,
        ..g.env()
    };

    let pkey = sample_key();
    let pool_id = pkey.pool_id();
    let sqrt_px = price_x18_to_sqrt_price_x96(U256::from(2u64) * PRICE_SCALE).unwrap();

    // Tx 0: initialize market at 0x9999
    let mut init_words = pool_key_words(&pkey).to_vec();
    init_words.push(encode_u256_word(sqrt_px));
    let tx0 = sign(0, &env, SETTLE_ADDRESS, U256::ZERO, call_data(sel::INITIALIZE, &init_words));

    // Tx 1: place ASK order for 5 native LUX @ 2.0 USDC (attaching 5 LUX msg.value)
    let five = U256::from(5u64) * PRICE_SCALE;
    let tx1 = sign(
        1,
        &env,
        SETTLE_ADDRESS,
        five,
        call_data(
            sel::place_order(),
            &[
                pool_id.0,
                encode_u256_word(U256::from(1u64)),
                encode_u256_word(U256::from(2u64) * PRICE_SCALE),
                encode_u256_word(five),
            ],
        ),
    );

    // Apply on two independent validator worlds
    for w in [&mut world_a, &mut world_b] {
        let r0 = block::apply(w, &env, 0, &tx0, sender).expect("tx0");
        assert!(
            r0.receipt.as_receipt_with_bloom().receipt.status.coerce_status(),
            "initialize succeeded"
        );
        let r1 = block::apply(w, &env, r0.gas_used, &tx1, sender).expect("tx1");
        assert!(
            r1.receipt.as_receipt_with_bloom().receipt.status.coerce_status(),
            "placeOrder succeeded"
        );
    }

    // 100% deterministic consensus state roots across validators
    assert_eq!(world_a.root(), world_b.root());

    // Simulated eth_call to 0x9997 getBestBidAsk & 0x9998 quoteExactInputSingle
    let sim = |to: Address, data: Vec<u8>| revm::context::TxEnv {
        caller: sender,
        kind: TxKind::Call(to),
        data: Bytes::from(data),
        gas_limit: 200_000,
        gas_price: 0,
        chain_id: Some(env.chain_id),
        ..Default::default()
    };
    let bba_res = block::call(
        world_a.clone(),
        &env,
        sim(VIEW_ADDRESS, call_data(sel::get_best_bid_ask(), &[pool_id.0])),
    )
    .expect("getBestBidAsk eth_call");
    let bba_out = bba_res.into_output().expect("bba output");
    assert_eq!(read_u256(&bba_out, 32).unwrap(), U256::from(2u64) * PRICE_SCALE);
    assert!(read_bool(&bba_out, 64).unwrap());

    let mut q_words = pool_key_words(&pkey).to_vec();
    q_words.push(encode_u256_word(U256::from(4u64) * PRICE_SCALE)); // 4 USDC -> 2 LUX gross
    q_words.push(encode_bool_word(false));
    let q_res = block::call(
        world_a,
        &env,
        sim(QUOTER_ADDRESS, call_data(sel::quote_exact_input_single(), &q_words)),
    )
    .expect("quote eth_call");
    let q_out = q_res.into_output().expect("quote output");
    // 4 USDC @ 2.0 = 2 LUX gross, minus 0.30% fee = 1.994 LUX
    assert_eq!(
        read_u256(&q_out, 0).unwrap(),
        U256::from(1_994_000_000_000_000_000u128)
    );
    let _ = encode_i32_word(0);
}
