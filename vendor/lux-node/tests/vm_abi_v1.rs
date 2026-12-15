// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use lux_node::vm_abi::{
    compute_wasm_manifest, sha3_256, AbiError, Envelope, HostBackend, MemHost, NativeVm, Opcode,
    Status, DEFAULT_MAX_FUEL_PER_BLOCK, FLAG_CANONICAL_EXEC, FLAG_NON_DETERMINISTIC_GUARD,
    WASM_REQUIRED_EXPORTS, WASM_REQUIRED_IMPORTS_MODULE,
};
use lux_node::vm_wasm::WasmVm;

fn from_hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct SharedMemHost(Arc<MemHost>);

impl HostBackend for SharedMemHost {
    fn kv_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AbiError> {
        self.0.kv_get(key)
    }
    fn kv_put(&self, key: &[u8], val: &[u8]) -> Result<(), AbiError> {
        self.0.kv_put(key, val)
    }
    fn kv_del(&self, key: &[u8]) -> Result<(), AbiError> {
        self.0.kv_del(key)
    }
    fn emit_warp(&self, payload: &[u8]) -> Result<(), AbiError> {
        self.0.emit_warp(payload)
    }
}

/// Verifies all 4 normative `hanzo_vm_abi_v1` vectors from HIP-1484
/// `schemas/multi-client-vectors.json` byte-for-byte.
#[test]
fn hip1484_vm_abi_v1_vectors() {
    struct VecCase {
        name: &'static str,
        opcode: Opcode,
        flags: u32,
        evm_chain_id: u64,
        payload_hex: &'static str,
        header_hex: &'static str,
        envelope_hex: &'static str,
        envelope_sha3: &'static str,
        expected_status: Status,
    }

    let cases = [
        VecCase {
            name: "init-lux-mainnet",
            opcode: Opcode::Init,
            flags: 0,
            evm_chain_id: 96369,
            payload_hex: "0x7f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef",
            header_hex: "0x48564d310001000100000000000000000001787100000020",
            envelope_hex: "0x48564d3100010001000000000000000000017871000000207f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef",
            envelope_sha3: "0xc15ec31c7e79c8967f513815ff48cf5d703151a5226bf9893d65072975da8da7",
            expected_status: Status::Ok,
        },
        VecCase {
            name: "verify-block-hanzo-mainnet",
            opcode: Opcode::VerifyBlock,
            flags: FLAG_CANONICAL_EXEC,
            evm_chain_id: 36963,
            payload_hex: "0xefe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66",
            header_hex: "0x48564d310001000200000001000000000000906300000020",
            envelope_hex: "0x48564d310001000200000001000000000000906300000020efe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66",
            envelope_sha3: "0x893d4d74bd7dbbf47a4b694411ec12fb243cf32e67ac7816699f08944ef10668",
            expected_status: Status::Ok,
        },
        VecCase {
            name: "state-root-zoo-mainnet",
            opcode: Opcode::StateRoot,
            flags: 0,
            evm_chain_id: 200200,
            payload_hex: "0x",
            header_hex: "0x48564d3100010004000000000000000000030e0800000000",
            envelope_hex: "0x48564d3100010004000000000000000000030e0800000000",
            envelope_sha3: "0xe2cc80228232d0d4020686e499a4ba1c0aa9c28756de73f68e3852a36186be3d",
            expected_status: Status::Ok,
        },
        VecCase {
            name: "reject-wrong-flags-non-deterministic",
            opcode: Opcode::VerifyBlock,
            flags: FLAG_NON_DETERMINISTIC_GUARD,
            evm_chain_id: 96367,
            payload_hex: "0xdeadbeef",
            header_hex: "0x48564d310001000280000000000000000001786f00000004",
            envelope_hex: "0x48564d310001000280000000000000000001786f00000004deadbeef",
            envelope_sha3: "0xbce5d8579e28a1470eea7c0db83270c40c3765deff72b9563aa18ddefd6d49a1",
            expected_status: Status::ErrNonDeterministic,
        },
    ];

    for tc in cases {
        let payload = from_hex(tc.payload_hex);
        let env = Envelope::new(tc.opcode, tc.flags, tc.evm_chain_id, payload);
        assert_eq!(
            env.header.encode().as_slice(),
            from_hex(tc.header_hex).as_slice(),
            "{}",
            tc.name
        );
        let raw = env.encode();
        assert_eq!(raw, from_hex(tc.envelope_hex), "{}", tc.name);
        assert_eq!(env.sha3_256().as_slice(), from_hex(tc.envelope_sha3).as_slice(), "{}", tc.name);

        match Envelope::decode(&raw) {
            Ok(dec) => {
                assert_eq!(tc.expected_status, Status::Ok, "{}", tc.name);
                assert_eq!(dec, env, "{}", tc.name);
            }
            Err(e) => {
                assert_eq!(e.status, tc.expected_status, "{}", tc.name);
            }
        }
    }
}

/// Verifies the normative `hanzo_vm_wasm_v1` manifest commitment byte-for-byte.
#[test]
fn hip1484_wasm_manifest_vector() {
    let sample_digest: [u8; 32] =
        from_hex("0xde322c665caffd6ec1e375699c35813ae8850017fc9276e2a6a733418693b460")
            .try_into()
            .unwrap();
    let want_preimage = from_hex(
        "0x68616e7a6f2f766d2d7761736d2d6d616e69666573742f7631000000000002faf080de322c665caffd6ec1e375699c35813ae8850017fc9276e2a6a733418693b4606d656d6f72790068616e7a6f5f766d5f616c6c6f630068616e7a6f5f766d5f667265650068616e7a6f5f766d5f696e69740068616e7a6f5f766d5f7665726966795f626c6f636b0068616e7a6f5f766d5f6275696c645f626c6f636b0068616e7a6f5f766d5f73746174655f726f6f740068616e7a6f5f766d5f736e617073686f745f6578706f72740068616e7a6f5f766d5f736e617073686f745f696d706f7274",
    );
    let want_sha3 = from_hex("0xa31e8d5d2ebdd22fbcdb0bbaef69197a193f2897c5c31bc6ab8aba68366cd3b5");

    let (preimage, digest) = compute_wasm_manifest(DEFAULT_MAX_FUEL_PER_BLOCK, &sample_digest);
    assert_eq!(preimage, want_preimage);
    assert_eq!(digest.as_slice(), want_sha3.as_slice());
}

fn compile_ref_plugin() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("tests/fixtures/ref_vm_v1.c");
    let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
    let out =
        std::env::temp_dir().join(format!("libhanzo_vm_ref_v1_rs_{}.{ext}", std::process::id()));
    let mut cmd = Command::new("cc");
    cmd.args(["-std=c99", "-O2", "-Wall", "-Wextra"]);
    if cfg!(target_os = "macos") {
        cmd.arg("-dynamiclib");
    } else {
        cmd.args(["-shared", "-fPIC"]);
    }
    cmd.arg("-o").arg(&out).arg(&src);
    let status = cmd.status().expect("invoke C compiler");
    assert!(status.success(), "cc failed compiling ref_vm_v1.c");
    out
}

#[test]
fn native_host_dlopen_and_all_opcodes() {
    let lib_path = compile_ref_plugin();
    let host = Arc::new(MemHost::new());
    const CHAIN_ID: u64 = 96369;

    let init_env = Envelope::new(
        Opcode::Init,
        0,
        CHAIN_ID,
        from_hex("0x7f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef"),
    );
    let vm = NativeVm::load(&lib_path, Box::new(SharedMemHost(host.clone())), &init_env)
        .expect("dlopen native vm");

    // Empty state root matches Rust MemHost::state_root byte-for-byte.
    let sr = vm.call(&Envelope::new(Opcode::StateRoot, 0, CHAIN_ID, vec![])).expect("state_root");
    assert_eq!(sr.payload.as_slice(), host.state_root(CHAIN_ID).as_slice());

    // VerifyBlock with canonical flag writes KV via host->kv_put and matches state root.
    let blk = from_hex("0xefe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66");
    let vb = vm
        .call(&Envelope::new(Opcode::VerifyBlock, FLAG_CANONICAL_EXEC, CHAIN_ID, blk))
        .expect("verify_block");
    let root1 = host.state_root(CHAIN_ID);
    assert_eq!(vb.payload.as_slice(), root1.as_slice());

    // Non-deterministic flag bit 31 MUST return HANZO_VM_ERR_NON_DETERMINISTIC (16)
    // and MUST NOT mutate state.
    let bad = Envelope::new(
        Opcode::VerifyBlock,
        FLAG_NON_DETERMINISTIC_GUARD,
        CHAIN_ID,
        from_hex("0xdeadbeef"),
    );
    let (_, st) = vm.call_raw(&bad.encode());
    assert_eq!(st, Status::ErrNonDeterministic);
    let sr_after = vm
        .call(&Envelope::new(Opcode::StateRoot, 0, CHAIN_ID, vec![]))
        .expect("state_root after bad flag");
    assert_eq!(sr_after.payload.as_slice(), root1.as_slice());

    // Wrong chain ID MUST return HANZO_VM_ERR_DOMAIN_MISMATCH (5).
    let (_, st_dom) = vm.call_raw(&Envelope::new(Opcode::StateRoot, 0, 36963, vec![]).encode());
    assert_eq!(st_dom, Status::ErrDomainMismatch);

    // Snapshot export -> import into fresh native VM instance matches state root.
    let snap = vm
        .call(&Envelope::new(Opcode::SnapshotExport, 0, CHAIN_ID, vec![]))
        .expect("snapshot_export");
    let host2 = Arc::new(MemHost::new());
    let vm2 = NativeVm::load(&lib_path, Box::new(SharedMemHost(host2.clone())), &init_env)
        .expect("dlopen native vm #2");
    let imp = vm2
        .call(&Envelope::new(Opcode::SnapshotImport, 0, CHAIN_ID, snap.payload))
        .expect("snapshot_import");
    assert_eq!(imp.payload.as_slice(), root1.as_slice());
    assert_eq!(host2.state_root(CHAIN_ID), root1);

    drop(vm2);
    drop(vm);
    let _ = std::fs::remove_file(&lib_path);
}

// ── Deterministic WASM binary builder (identical bytecode to Go test) ─────

fn push_uleb32(buf: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb64(buf: &mut Vec<u8>, mut v: i64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        buf.push(b);
        if done {
            break;
        }
    }
}

fn push_name(buf: &mut Vec<u8>, s: &str) {
    push_uleb32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

fn wasm_sec(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    push_uleb32(&mut out, body.len() as u32);
    out.extend_from_slice(body);
    out
}

fn build_valid_deterministic_wasm() -> Vec<u8> {
    let mut type_sec = Vec::new();
    push_uleb32(&mut type_sec, 4);
    type_sec.extend_from_slice(&[0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7F]);
    type_sec.extend_from_slice(&[0x60, 3, 0x7F, 0x7F, 0x7F, 1, 0x7F]);
    type_sec.extend_from_slice(&[0x60, 1, 0x7F, 1, 0x7F]);
    type_sec.extend_from_slice(&[0x60, 2, 0x7F, 0x7F, 0]);

    let mut imp_sec = Vec::new();
    push_uleb32(&mut imp_sec, 2);
    push_name(&mut imp_sec, WASM_REQUIRED_IMPORTS_MODULE);
    push_name(&mut imp_sec, "kv_put");
    imp_sec.push(0x00);
    push_uleb32(&mut imp_sec, 0);
    push_name(&mut imp_sec, WASM_REQUIRED_IMPORTS_MODULE);
    push_name(&mut imp_sec, "sha3_256");
    imp_sec.push(0x00);
    push_uleb32(&mut imp_sec, 1);

    let mut func_sec = Vec::new();
    push_uleb32(&mut func_sec, 8);
    for ti in [2u32, 3, 0, 0, 0, 0, 0, 0] {
        push_uleb32(&mut func_sec, ti);
    }

    let mut mem_sec = Vec::new();
    push_uleb32(&mut mem_sec, 1);
    mem_sec.extend_from_slice(&[0x00, 0x01]);

    let mut glob_sec = Vec::new();
    push_uleb32(&mut glob_sec, 1);
    glob_sec.extend_from_slice(&[0x7F, 0x01, 0x41]);
    push_sleb64(&mut glob_sec, 1024);
    glob_sec.push(0x0B);

    let mut exp_sec = Vec::new();
    push_uleb32(&mut exp_sec, 9);
    push_name(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_uleb32(&mut exp_sec, 0);
    for (name, idx) in [
        ("hanzo_vm_alloc", 2u32),
        ("hanzo_vm_free", 3),
        ("hanzo_vm_init", 4),
        ("hanzo_vm_verify_block", 5),
        ("hanzo_vm_build_block", 6),
        ("hanzo_vm_state_root", 7),
        ("hanzo_vm_snapshot_export", 8),
        ("hanzo_vm_snapshot_import", 9),
    ] {
        push_name(&mut exp_sec, name);
        exp_sec.push(0x00);
        push_uleb32(&mut exp_sec, idx);
    }

    let mut data_sec = Vec::new();
    push_uleb32(&mut data_sec, 1);
    data_sec.extend_from_slice(&[0x00, 0x41, 16, 0x0B, 3, b'b', b'l', b'k']);

    let wrap_body = |locals: &[u8], instrs: &[u8]| -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(locals);
        b.extend_from_slice(instrs);
        b.push(0x0B);
        let mut out = Vec::new();
        push_uleb32(&mut out, b.len() as u32);
        out.extend_from_slice(&b);
        out
    };

    let alloc_code = [0x23, 0x00, 0x21, 0x01, 0x20, 0x01, 0x20, 0x00, 0x6A, 0x24, 0x00, 0x20, 0x01];
    let free_body = wrap_body(&[0x00], &[]);
    let stub_body = wrap_body(
        &[0x00],
        &[
            0x20, 0x02, 0x41, 0x00, 0x36, 0x02, 0x00, 0x20, 0x03, 0x41, 0x00, 0x36, 0x02, 0x00,
            0x41, 0x00,
        ],
    );

    let mut vb = Vec::new();
    vb.extend_from_slice(&[
        0x20, 0x01, 0x41, 24, 0x4B, 0x04, 0x40, 0x20, 0x00, 0x2D, 0x00, 24, 0x21, 0x05, 0x0B,
    ]);
    vb.extend_from_slice(&[
        0x41, 16, 0x41, 3, 0x20, 0x00, 0x41, 24, 0x6A, 0x20, 0x01, 0x41, 24, 0x6B, 0x10, 0x00, 0x1A,
    ]);
    vb.extend_from_slice(&[
        0x02, 0x40, 0x03, 0x40, 0x20, 0x04, 0x20, 0x05, 0x4F, 0x0D, 0x01, 0x20, 0x04, 0x41, 0x01,
        0x6A, 0x21, 0x04, 0x0C, 0x00, 0x0B, 0x0B,
    ]);
    vb.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x41]);
    push_sleb64(&mut vb, 8192 + 24);
    vb.extend_from_slice(&[0x10, 0x01, 0x1A]);
    for off in (0u32..24).step_by(4) {
        vb.push(0x41);
        push_sleb64(&mut vb, (8192 + off) as i64);
        vb.extend_from_slice(&[0x20, 0x00, 0x28, 0x02]);
        push_uleb32(&mut vb, off);
        vb.extend_from_slice(&[0x36, 0x02, 0x00]);
    }
    vb.push(0x41);
    push_sleb64(&mut vb, 8192 + 8);
    vb.extend_from_slice(&[0x41, 0x00, 0x36, 0x02, 0x00]);
    vb.push(0x41);
    push_sleb64(&mut vb, 8192 + 20);
    vb.push(0x41);
    push_sleb64(&mut vb, 0x2000_0000);
    vb.extend_from_slice(&[0x36, 0x02, 0x00]);
    vb.extend_from_slice(&[0x20, 0x02, 0x41]);
    push_sleb64(&mut vb, 8192);
    vb.extend_from_slice(&[0x36, 0x02, 0x00]);
    vb.extend_from_slice(&[0x20, 0x03, 0x41, 56, 0x36, 0x02, 0x00]);
    vb.extend_from_slice(&[0x41, 0x00]);

    let mut code_sec = Vec::new();
    push_uleb32(&mut code_sec, 8);
    code_sec.extend_from_slice(&wrap_body(&[0x01, 0x01, 0x7F], &alloc_code));
    code_sec.extend_from_slice(&free_body);
    code_sec.extend_from_slice(&stub_body);
    code_sec.extend_from_slice(&wrap_body(&[0x01, 0x02, 0x7F], &vb));
    code_sec.extend_from_slice(&stub_body);
    code_sec.extend_from_slice(&stub_body);
    code_sec.extend_from_slice(&stub_body);
    code_sec.extend_from_slice(&stub_body);

    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    out.extend_from_slice(&wasm_sec(1, &type_sec));
    out.extend_from_slice(&wasm_sec(2, &imp_sec));
    out.extend_from_slice(&wasm_sec(3, &func_sec));
    out.extend_from_slice(&wasm_sec(5, &mem_sec));
    out.extend_from_slice(&wasm_sec(6, &glob_sec));
    out.extend_from_slice(&wasm_sec(7, &exp_sec));
    out.extend_from_slice(&wasm_sec(10, &code_sec));
    out.extend_from_slice(&wasm_sec(11, &data_sec));
    out
}

#[test]
fn wasm_host_deterministic_execution_and_fuel_rollback() {
    let wasm = build_valid_deterministic_wasm();
    let host = MemHost::new();
    let mut vm = WasmVm::load(&wasm, 500).expect("load deterministic wasm");

    // Verify manifest commitment matches ComputeWASMManifest over raw bytes.
    let raw_sha3 = sha3_256(&wasm);
    let (_, want_manifest) = compute_wasm_manifest(500, &raw_sha3);
    assert_eq!(vm.info().manifest_sha3_256, want_manifest);

    // Valid block with 5 iterations executes deterministically.
    let req =
        Envelope::new(Opcode::VerifyBlock, FLAG_CANONICAL_EXEC, 36963, vec![5, 0xAA, 0xBB, 0xCC]);
    let resp = vm.call(&host, &req).expect("verify_block iters=5");
    assert_eq!(resp.payload.as_slice(), req.sha3_256().as_slice());
    assert!(vm.last_fuel_used() > 0 && vm.last_fuel_used() <= 500);
    assert_eq!(host.kv_get(b"blk").unwrap().as_deref(), Some(&[5u8, 0xAA, 0xBB, 0xCC][..]));
    let root_before_oof = host.state_root(36963);

    // Fuel exhaustion (iters=200 -> > 500 instructions) returns HANZO_VM_ERR_OUT_OF_FUEL (8)
    // and rolls back KV and memory atomically!
    let oof =
        Envelope::new(Opcode::VerifyBlock, FLAG_CANONICAL_EXEC, 36963, vec![200, 0xFF, 0xEE, 0xDD]);
    let err = vm.call(&host, &oof).expect_err("must exhaust fuel");
    assert_eq!(err.status, Status::ErrOutOfFuel);
    assert_eq!(host.state_root(36963), root_before_oof);

    // Subsequent valid block succeeds cleanly.
    let req2 = Envelope::new(Opcode::VerifyBlock, 0, 36963, vec![2, 0x11, 0x22]);
    let resp2 = vm.call(&host, &req2).expect("post-OOF valid block");
    assert_eq!(resp2.payload.as_slice(), req2.sha3_256().as_slice());
}

#[test]
fn wasm_host_rejects_all_forbidden_features() {
    let build_mod = |imp_mod: &str,
                     imp_fn: &str,
                     mem_flags: u8,
                     extra_instr: &[u8],
                     drop_export: bool,
                     use_float_type: bool|
     -> Vec<u8> {
        let mut type_sec = Vec::new();
        push_uleb32(&mut type_sec, 1);
        if use_float_type {
            type_sec.extend_from_slice(&[0x60, 1, 0x7D, 0]);
        } else {
            type_sec.extend_from_slice(&[0x60, 0, 0]);
        }

        let has_imp = !imp_mod.is_empty();
        let mut imp_sec = Vec::new();
        if has_imp {
            push_uleb32(&mut imp_sec, 1);
            push_name(&mut imp_sec, imp_mod);
            push_name(&mut imp_sec, imp_fn);
            imp_sec.push(0x00);
            push_uleb32(&mut imp_sec, 0);
        }

        let mut func_sec = Vec::new();
        push_uleb32(&mut func_sec, 1);
        push_uleb32(&mut func_sec, 0);

        let mut mem_sec = Vec::new();
        push_uleb32(&mut mem_sec, 1);
        mem_sec.push(mem_flags);
        push_uleb32(&mut mem_sec, 1);
        if (mem_flags & 0x01) != 0 {
            push_uleb32(&mut mem_sec, 2);
        }

        let mut exps: Vec<&str> = WASM_REQUIRED_EXPORTS.to_vec();
        if drop_export {
            exps.pop();
        }
        let mut exp_sec = Vec::new();
        push_uleb32(&mut exp_sec, exps.len() as u32);
        let fn_idx = if has_imp { 1u32 } else { 0u32 };
        for name in exps {
            push_name(&mut exp_sec, name);
            if name == "memory" {
                exp_sec.push(0x02);
                push_uleb32(&mut exp_sec, 0);
            } else {
                exp_sec.push(0x00);
                push_uleb32(&mut exp_sec, fn_idx);
            }
        }

        let mut body = vec![0x00];
        body.extend_from_slice(extra_instr);
        body.push(0x0B);
        let mut code_sec = Vec::new();
        push_uleb32(&mut code_sec, 1);
        push_uleb32(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);

        let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        out.extend_from_slice(&wasm_sec(1, &type_sec));
        if has_imp {
            out.extend_from_slice(&wasm_sec(2, &imp_sec));
        }
        out.extend_from_slice(&wasm_sec(3, &func_sec));
        out.extend_from_slice(&wasm_sec(5, &mem_sec));
        out.extend_from_slice(&wasm_sec(7, &exp_sec));
        out.extend_from_slice(&wasm_sec(10, &code_sec));
        out
    };

    let cases: [(&str, Vec<u8>, Status); 10] = [
        ("shared-memory", build_mod("", "", 0x03, &[], false, false), Status::ErrNonDeterministic),
        (
            "threads-atomic",
            build_mod("", "", 0x00, &[0xFE, 0x03, 0x00], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "relaxed-simd",
            build_mod("", "", 0x00, &[0xFD, 0x80, 0x02], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "wasi-clock",
            build_mod("wasi_snapshot_preview1", "clock_time_get", 0x00, &[], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "wasi-random",
            build_mod("wasi_snapshot_preview1", "random_get", 0x00, &[], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "wasi-fd-read",
            build_mod("wasi_snapshot_preview1", "fd_read", 0x00, &[], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "wasi-sock-recv",
            build_mod("wasi_snapshot_preview1", "sock_recv", 0x00, &[], false, false),
            Status::ErrNonDeterministic,
        ),
        (
            "float-op",
            build_mod("", "", 0x00, &[0x43, 0, 0, 0, 0, 0x1A], false, false),
            Status::ErrNonDeterministic,
        ),
        ("float-type", build_mod("", "", 0x00, &[], false, true), Status::ErrNonDeterministic),
        ("missing-export", build_mod("", "", 0x00, &[], true, false), Status::ErrBadFrame),
    ];

    for (name, bytes, want) in cases {
        let err = match WasmVm::load(&bytes, 0) {
            Ok(_) => panic!("expected load-time rejection for {name}"),
            Err(e) => e,
        };
        assert_eq!(err.status, want, "{name}: {err}");
    }
}
