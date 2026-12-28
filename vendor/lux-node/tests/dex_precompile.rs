// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! End-to-end JSON-RPC test of the leaderless on-chain CLOB DEX precompiles
//! (`0x...9999` settle, `0x...9998` quoter, `0x...9997` view, `0x...9996`
//! position) running live through `lux_node::evm::Evm`.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{address, Address, Bytes, Signature, TxKind, B256, I256, U256};
use k256::ecdsa::SigningKey;
use lux_evm::dex::abi::{
    encode_address_word, encode_bool_word, encode_u256_word, price_x18_to_sqrt_price_x96,
    read_b256, read_bool, read_u256, sel, PoolKey,
};
use lux_evm::dex::{POSITION_ADDRESS, PRICE_SCALE, QUOTER_ADDRESS, SETTLE_ADDRESS, VIEW_ADDRESS};
use lux_evm::{Alloc, Genesis};
use lux_node::evm::Evm;
use lux_node::vm::Vm;
use serde_json::json;

fn key_and_addr(seed: u8) -> (SigningKey, Address) {
    let sk = SigningKey::from_bytes(&[seed; 32].into()).expect("signing key");
    let pk = sk.verifying_key().to_encoded_point(false);
    let h = alloy_primitives::keccak256(&pk.as_bytes()[1..]);
    (sk, Address::from_slice(&h[12..]))
}

fn sign_call(
    sk: &SigningKey,
    chain_id: u64,
    nonce: u64,
    to: Address,
    value: U256,
    data: Vec<u8>,
) -> String {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 500_000,
        max_fee_per_gas: 50_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(to),
        value,
        input: Bytes::from(data),
        access_list: Default::default(),
    };
    let (sig, rec) = sk
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .expect("sign");
    let sig = Signature::from_scalars_and_parity(
        B256::from_slice(&sig.r().to_bytes()),
        B256::from_slice(&sig.s().to_bytes()),
        rec.is_y_odd(),
    );
    let env = TxEnvelope::Eip1559(tx.into_signed(sig));
    let mut raw = Vec::new();
    env.encode_2718(&mut raw);
    format!("0x{}", alloy_primitives::hex::encode(raw))
}

fn encode_call(selector: u32, words: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + words.len() * 32);
    out.extend_from_slice(&selector.to_be_bytes());
    for w in words {
        out.extend_from_slice(w);
    }
    out
}

fn pool_words(k: &PoolKey) -> Vec<[u8; 32]> {
    let raw = k.encode();
    (0..5)
        .map(|i| {
            let mut w = [0u8; 32];
            w.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
            w
        })
        .collect()
}

fn decode_hex_result(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    alloy_primitives::hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("valid hex")
}

#[test]
fn leaderless_dex_precompiles_execute_end_to_end_over_evm_rpc() {
    let (maker_sk, maker) = key_and_addr(0x11);
    let (taker_sk, taker) = key_and_addr(0x22);
    let g = Genesis {
        alloc: vec![
            (maker, Alloc::funded(U256::from(1_000u64) * PRICE_SCALE)),
            (taker, Alloc::funded(U256::from(1_000u64) * PRICE_SCALE)),
        ],
        fee: lux_evm::fee::Config {
            min_block_gas_cost: 0,
            max_block_gas_cost: 0,
            block_gas_cost_step: 0,
            ..lux_evm::fee::Config::DEFAULT
        },
        ..lux_evm::genesis::localnet()
    };
    let evm = Evm::new(g);
    let chain_id = evm.chain_id();

    let key = PoolKey {
        currency0: Address::ZERO,
        currency1: address!("0x00000000000000000000000000000000000000aa"),
        fee: 3_000,
        tick_spacing: 60,
        hooks: Address::ZERO,
    };
    let pool_id = key.pool_id();
    let price_2 = U256::from(2u64) * PRICE_SCALE;
    let sqrt_2 = price_x18_to_sqrt_price_x96(price_2).unwrap();

    // Block 1: maker initializes market & places a resting ASK for 10 LUX @ 2.0 USDC
    let mut init_words = pool_words(&key);
    init_words.push(encode_u256_word(sqrt_2));
    let tx_init = sign_call(
        &maker_sk,
        chain_id,
        0,
        SETTLE_ADDRESS,
        U256::ZERO,
        encode_call(sel::INITIALIZE, &init_words),
    );
    let ten = U256::from(10u64) * PRICE_SCALE;
    let tx_ask = sign_call(
        &maker_sk,
        chain_id,
        1,
        SETTLE_ADDRESS,
        ten,
        encode_call(
            sel::place_order(),
            &[
                pool_id.0,
                encode_u256_word(U256::from(1u64)),
                encode_u256_word(price_2),
                encode_u256_word(ten),
            ],
        ),
    );
    evm.call("eth_sendRawTransaction", &json!([tx_init]))
        .expect("submit init");
    evm.call("eth_sendRawTransaction", &json!([tx_ask]))
        .expect("submit ask");
    let b1 = evm.build().expect("build block 1");
    evm.verify(&b1.id()).expect("verify block 1");
    evm.accept(&b1.id()).expect("accept block 1");

    // eth_call against 0x9997 (view), 0x9998 (quoter), 0x9996 (position)
    let call_view = evm
        .call(
            "eth_call",
            &json!([{
                "to": format!("{VIEW_ADDRESS:#x}"),
                "data": format!("0x{}", alloy_primitives::hex::encode(encode_call(sel::get_best_bid_ask(), &[pool_id.0]))),
            }, "latest"]),
        )
        .expect("0x9997 getBestBidAsk");
    let bba = decode_hex_result(&call_view);
    assert_eq!(read_u256(&bba, 32).unwrap(), price_2);
    assert!(read_bool(&bba, 64).unwrap());

    let mut q_words = pool_words(&key);
    q_words.push(encode_u256_word(U256::from(10u64) * PRICE_SCALE));
    q_words.push(encode_bool_word(false));
    let call_quote = evm
        .call(
            "eth_call",
            &json!([{
                "to": format!("{QUOTER_ADDRESS:#x}"),
                "data": format!("0x{}", alloy_primitives::hex::encode(encode_call(sel::quote_exact_input_single(), &q_words))),
            }, "latest"]),
        )
        .expect("0x9998 quoteExactInputSingle");
    let quoted_out = read_u256(&decode_hex_result(&call_quote), 0).unwrap();
    assert_eq!(quoted_out, U256::from(4_985_000_000_000_000_000u128));

    let call_pos = evm
        .call(
            "eth_call",
            &json!([{
                "to": format!("{POSITION_ADDRESS:#x}"),
                "data": format!("0x{}", alloy_primitives::hex::encode(encode_call(sel::positions_of(), &[encode_address_word(maker)]))),
            }, "latest"]),
        )
        .expect("0x9996 positionsOf");
    let pos_bytes = decode_hex_result(&call_pos);
    assert_eq!(read_u256(&pos_bytes, 32).unwrap(), U256::from(1u64));
    let order_id = read_b256(&pos_bytes, 64).unwrap();
    assert_ne!(order_id, B256::ZERO);

    // Block 2: taker deposits 10 USDC and swaps for LUX on 0x9999
    let ten_usdc = U256::from(10u64) * PRICE_SCALE;
    let tx_dep = sign_call(
        &taker_sk,
        chain_id,
        0,
        SETTLE_ADDRESS,
        U256::ZERO,
        encode_call(
            sel::DEPOSIT,
            &[
                encode_address_word(key.currency1),
                encode_u256_word(ten_usdc),
            ],
        ),
    );
    let mut sw_words = pool_words(&key);
    sw_words.push(encode_bool_word(false));
    sw_words.push(I256::try_from(ten_usdc).unwrap().to_be_bytes());
    sw_words.push(encode_u256_word(U256::ZERO));
    let tx_swap = sign_call(
        &taker_sk,
        chain_id,
        1,
        SETTLE_ADDRESS,
        U256::ZERO,
        encode_call(sel::SWAP, &sw_words),
    );
    evm.call("eth_sendRawTransaction", &json!([tx_dep]))
        .expect("submit deposit");
    evm.call("eth_sendRawTransaction", &json!([tx_swap]))
        .expect("submit swap");
    let b2 = evm.build().expect("build block 2");
    evm.verify(&b2.id()).expect("verify block 2");
    evm.accept(&b2.id()).expect("accept block 2");

    // Verify taker's filled LUX balance via 0x9999 balanceOf eth_call
    let call_bal = evm
        .call(
            "eth_call",
            &json!([{
                "to": format!("{SETTLE_ADDRESS:#x}"),
                "data": format!("0x{}", alloy_primitives::hex::encode(encode_call(
                    sel::BALANCE_OF,
                    &[encode_address_word(taker), encode_address_word(key.currency0)],
                ))),
            }, "latest"]),
        )
        .expect("0x9999 balanceOf");
    assert_eq!(read_u256(&decode_hex_result(&call_bal), 0).unwrap(), quoted_out);
}
