// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic WebAssembly Core 2.0 Subset VM validator & metered host
//! (`hanzo_vm_wasm_v1`, HIP-1484 Section 3.2).
//!
//! Enforces:
//! - Hard load-time rejection of `threads` (`0xFE`), `shared-memory` (memory
//!   limits bit 1), `relaxed-simd` (`0xFD >= 0x100`), ambient WASI imports
//!   (`wasi_clock_time_get`, `wasi_random_get`, `wasi_fd_read`, `wasi_sock_recv`),
//!   disallowed import modules/functions, unsealed NaN floating-point types/ops,
//!   and missing required exports.
//! - Deterministic instruction-level fuel metering (`default = 50,000,000`) with
//!   transactional KV rollback on `HANZO_VM_ERR_OUT_OF_FUEL` (`8`) or failure.
//! - Bit-exact HIP-1484 manifest commitment computation.

use std::collections::BTreeMap;

use crate::vm_abi::{
    compute_wasm_manifest, sha3_256, AbiError, Envelope, HostBackend, Opcode, Status, TxOverlay,
    DEFAULT_MAX_FUEL_PER_BLOCK, WASM_REQUIRED_EXPORTS, WASM_REQUIRED_IMPORTS_MODULE,
};

const ALLOWED_HOST_FUNCS: [&str; 6] =
    ["kv_get", "kv_put", "kv_del", "sha3_256", "verify_mldsa65", "emit_warp"];

const FORBIDDEN_WASI_FUNCS: [&str; 8] = [
    "wasi_clock_time_get",
    "clock_time_get",
    "wasi_random_get",
    "random_get",
    "wasi_fd_read",
    "fd_read",
    "wasi_sock_recv",
    "sock_recv",
];

#[derive(Clone, Debug)]
pub struct WasmValidationInfo {
    pub module_sha3_256: [u8; 32],
    pub manifest_preimage: Vec<u8>,
    pub manifest_sha3_256: [u8; 32],
    pub max_fuel_per_block: u64,
    pub imported_funcs: usize,
    pub defined_funcs: usize,
}

#[derive(Clone, Debug)]
struct FuncType {
    params: Vec<u8>,
    results: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ImportFunc {
    name: String,
    type_idx: u32,
}

#[derive(Clone, Debug)]
struct DefinedFunc {
    type_idx: u32,
    locals: Vec<u8>, // additional locals beyond params
    body: Vec<u8>,   // raw instruction stream including trailing 0x0B
}

#[derive(Clone, Debug)]
struct GlobalDef {
    mutable: bool,
    init: i64,
}

#[derive(Clone, Debug)]
struct DataSeg {
    offset: usize,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ParsedModule {
    types: Vec<FuncType>,
    imports: Vec<ImportFunc>,
    funcs: Vec<DefinedFunc>,
    initial_mem_pages: usize,
    globals: Vec<GlobalDef>,
    exports: BTreeMap<String, (u8, u32)>,
    data_segs: Vec<DataSeg>,
    info: WasmValidationInfo,
}

/// Validate raw WASM bytes against HIP-1484 Section 3.2 without executing.
pub fn validate_wasm_module(
    wasm_bytes: &[u8],
    max_fuel_per_block: u64,
) -> Result<WasmValidationInfo, AbiError> {
    let parsed = parse_and_validate(wasm_bytes, max_fuel_per_block)?;
    Ok(parsed.info)
}

fn parse_and_validate(
    wasm_bytes: &[u8],
    max_fuel_per_block: u64,
) -> Result<ParsedModule, AbiError> {
    let max_fuel =
        if max_fuel_per_block == 0 { DEFAULT_MAX_FUEL_PER_BLOCK } else { max_fuel_per_block };
    if wasm_bytes.len() < 8 || &wasm_bytes[0..4] != b"\0asm" {
        return Err(AbiError::new(Status::ErrBadFrame, "invalid wasm magic"));
    }
    if wasm_bytes[4..8] != [1, 0, 0, 0] {
        return Err(AbiError::new(Status::ErrUnsupportedVer, "unsupported wasm binary version"));
    }

    let mut r = Reader { b: wasm_bytes, pos: 8 };
    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut func_type_indices = Vec::new();
    let mut funcs = Vec::new();
    let mut initial_mem_pages = 1usize;
    let mut globals = Vec::new();
    let mut exports = BTreeMap::new();
    let mut data_segs = Vec::new();

    while r.pos < r.b.len() {
        let sec_id = r.read_byte()?;
        let sec_len = r.read_u32()? as usize;
        if r.pos + sec_len > r.b.len() {
            return Err(AbiError::new(Status::ErrBadFrame, "truncated wasm section"));
        }
        let mut sub = Reader { b: &r.b[r.pos..r.pos + sec_len], pos: 0 };
        r.pos += sec_len;

        match sec_id {
            0 => {} // custom
            1 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let tag = sub.read_byte()?;
                    if tag != 0x60 {
                        return Err(AbiError::new(
                            Status::ErrNonDeterministic,
                            format!("unsupported type form 0x{tag:02x}"),
                        ));
                    }
                    let params = read_checked_valtypes(&mut sub)?;
                    let results = read_checked_valtypes(&mut sub)?;
                    types.push(FuncType { params, results });
                }
            }
            2 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let mod_name = sub.read_name()?;
                    let field_name = sub.read_name()?;
                    let kind = sub.read_byte()?;
                    if FORBIDDEN_WASI_FUNCS.contains(&field_name.as_str()) {
                        return Err(AbiError::new(
                            Status::ErrNonDeterministic,
                            format!("forbidden ambient WASI import {mod_name}.{field_name}"),
                        ));
                    }
                    if mod_name.starts_with("wasi") {
                        return Err(AbiError::new(
                            Status::ErrNonDeterministic,
                            format!("forbidden ambient WASI module {mod_name}.{field_name}"),
                        ));
                    }
                    if mod_name != WASM_REQUIRED_IMPORTS_MODULE {
                        return Err(AbiError::new(
                            Status::ErrNonDeterministic,
                            format!(
                                "disallowed import module {mod_name} (only {WASM_REQUIRED_IMPORTS_MODULE} allowed)"
                            ),
                        ));
                    }
                    match kind {
                        0x00 => {
                            if !ALLOWED_HOST_FUNCS.contains(&field_name.as_str()) {
                                return Err(AbiError::new(
                                    Status::ErrNonDeterministic,
                                    format!("disallowed host import {mod_name}.{field_name}"),
                                ));
                            }
                            let type_idx = sub.read_u32()?;
                            imports.push(ImportFunc { name: field_name, type_idx });
                        }
                        0x01 => {
                            let _ = sub.read_byte()?;
                            check_limits(&mut sub, false)?;
                        }
                        0x02 => {
                            let min = check_limits(&mut sub, true)?;
                            initial_mem_pages = min as usize;
                        }
                        0x03 => {
                            let vt = sub.read_byte()?;
                            reject_float_valtype(vt)?;
                            let _ = sub.read_byte()?;
                        }
                        _ => {
                            return Err(AbiError::new(
                                Status::ErrBadFrame,
                                format!("unknown import kind 0x{kind:02x}"),
                            ));
                        }
                    }
                }
            }
            3 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    func_type_indices.push(sub.read_u32()?);
                }
            }
            4 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let _ = sub.read_byte()?;
                    check_limits(&mut sub, false)?;
                }
            }
            5 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let min = check_limits(&mut sub, true)?;
                    initial_mem_pages = min as usize;
                }
            }
            6 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let vt = sub.read_byte()?;
                    reject_float_valtype(vt)?;
                    let mutable = sub.read_byte()? != 0;
                    let init_start = sub.pos;
                    scan_expr(&mut sub)?;
                    let init_val = eval_const_expr(&sub.b[init_start..sub.pos])?;
                    globals.push(GlobalDef { mutable, init: init_val });
                }
            }
            7 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let name = sub.read_name()?;
                    let kind = sub.read_byte()?;
                    let idx = sub.read_u32()?;
                    exports.insert(name, (kind, idx));
                }
            }
            10 => {
                let cnt = sub.read_u32()?;
                for i in 0..cnt as usize {
                    let blen = sub.read_u32()? as usize;
                    if sub.pos + blen > sub.b.len() {
                        return Err(AbiError::new(
                            Status::ErrBadFrame,
                            "truncated wasm function body",
                        ));
                    }
                    let mut body_r = Reader { b: &sub.b[sub.pos..sub.pos + blen], pos: 0 };
                    sub.pos += blen;
                    let lgroups = body_r.read_u32()?;
                    let mut locals = Vec::new();
                    for _ in 0..lgroups {
                        let lcnt = body_r.read_u32()?;
                        let vt = body_r.read_byte()?;
                        reject_float_valtype(vt)?;
                        for _ in 0..lcnt {
                            locals.push(vt);
                        }
                    }
                    let code_start = body_r.pos;
                    scan_expr(&mut body_r)?;
                    let type_idx = *func_type_indices.get(i).ok_or_else(|| {
                        AbiError::new(Status::ErrBadFrame, "code/func section length mismatch")
                    })?;
                    funcs.push(DefinedFunc {
                        type_idx,
                        locals,
                        body: body_r.b[code_start..body_r.pos].to_vec(),
                    });
                }
            }
            11 => {
                let cnt = sub.read_u32()?;
                for _ in 0..cnt {
                    let mode = sub.read_u32()?;
                    let offset = match mode {
                        0 => {
                            let s = sub.pos;
                            scan_expr(&mut sub)?;
                            Some(eval_const_expr(&sub.b[s..sub.pos])? as usize)
                        }
                        1 => None,
                        2 => {
                            let _ = sub.read_u32()?;
                            let s = sub.pos;
                            scan_expr(&mut sub)?;
                            Some(eval_const_expr(&sub.b[s..sub.pos])? as usize)
                        }
                        _ => {
                            return Err(AbiError::new(
                                Status::ErrBadFrame,
                                "invalid data segment mode",
                            ));
                        }
                    };
                    let dlen = sub.read_u32()? as usize;
                    if sub.pos + dlen > sub.b.len() {
                        return Err(AbiError::new(Status::ErrBadFrame, "truncated data segment"));
                    }
                    let bytes = sub.b[sub.pos..sub.pos + dlen].to_vec();
                    sub.pos += dlen;
                    if let Some(off) = offset {
                        data_segs.push(DataSeg { offset: off, bytes });
                    }
                }
            }
            _ => {}
        }
    }

    for &req in &WASM_REQUIRED_EXPORTS {
        let Some(&(kind, _)) = exports.get(req) else {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!("missing required hanzo_vm_wasm_v1 export {req:?}"),
            ));
        };
        if req == "memory" && kind != 0x02 {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                "export \"memory\" must be linear memory",
            ));
        }
        if req != "memory" && kind != 0x00 {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!("export {req:?} must be a function"),
            ));
        }
    }

    let module_sha3_256 = sha3_256(wasm_bytes);
    let (manifest_preimage, manifest_sha3_256) = compute_wasm_manifest(max_fuel, &module_sha3_256);
    let info = WasmValidationInfo {
        module_sha3_256,
        manifest_preimage,
        manifest_sha3_256,
        max_fuel_per_block: max_fuel,
        imported_funcs: imports.len(),
        defined_funcs: funcs.len(),
    };

    Ok(ParsedModule { types, imports, funcs, initial_mem_pages, globals, exports, data_segs, info })
}

fn reject_float_valtype(vt: u8) -> Result<(), AbiError> {
    if vt == 0x7D || vt == 0x7C {
        return Err(AbiError::new(
            Status::ErrNonDeterministic,
            format!("forbidden unsealed-nan-float-ops value type 0x{vt:02x}"),
        ));
    }
    Ok(())
}

fn read_checked_valtypes(r: &mut Reader<'_>) -> Result<Vec<u8>, AbiError> {
    let n = r.read_u32()?;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let vt = r.read_byte()?;
        reject_float_valtype(vt)?;
        out.push(vt);
    }
    Ok(out)
}

fn check_limits(r: &mut Reader<'_>, is_memory: bool) -> Result<u32, AbiError> {
    let flags = r.read_byte()?;
    if is_memory && (flags & 0x02) != 0 {
        return Err(AbiError::new(
            Status::ErrNonDeterministic,
            "forbidden shared-memory / threads memory limit flag",
        ));
    }
    let min = r.read_u32()?;
    if (flags & 0x01) != 0 {
        let _max = r.read_u32()?;
    }
    Ok(min)
}

fn is_float_opcode(op: u8) -> bool {
    matches!(
        op,
        0x2A..=0x2B
            | 0x38..=0x39
            | 0x43..=0x44
            | 0x5B..=0x66
            | 0x8B..=0xA6
            | 0xA8..=0xBB
            | 0xBD..=0xBF
    )
}

fn scan_expr(r: &mut Reader<'_>) -> Result<(), AbiError> {
    let mut depth = 1usize;
    while depth > 0 {
        let op = r.read_byte()?;
        if is_float_opcode(op) {
            return Err(AbiError::new(
                Status::ErrNonDeterministic,
                format!("forbidden unsealed-nan-float-ops instruction 0x{op:02x}"),
            ));
        }
        match op {
            0x00 | 0x01 | 0x05 | 0x0F | 0x1A | 0x1B => {}
            0x02..=0x04 => {
                let bt = r.read_byte()?;
                reject_float_valtype(bt)?;
                if !matches!(bt, 0x40 | 0x7F | 0x7E | 0x7B | 0x70 | 0x6F) {
                    r.pos -= 1;
                    let _ = r.read_s64()?;
                }
                depth += 1;
            }
            0x0B => depth -= 1,
            0x0C | 0x0D | 0x10 | 0x20..=0x26 | 0xD2 => {
                let _ = r.read_u32()?;
            }
            0x0E => {
                let cnt = r.read_u32()?;
                for _ in 0..=cnt {
                    let _ = r.read_u32()?;
                }
            }
            0x11 => {
                let _ = r.read_u32()?;
                let _ = r.read_u32()?;
            }
            0x1C => {
                let _ = read_checked_valtypes(r)?;
            }
            0x28..=0x29 | 0x2C..=0x37 | 0x3A..=0x3E => {
                let _ = r.read_u32()?;
                let _ = r.read_u32()?;
            }
            0x3F | 0x40 => {
                let _ = r.read_byte()?;
            }
            0x41 => {
                let _ = r.read_s32()?;
            }
            0x42 => {
                let _ = r.read_s64()?;
            }
            0xD0 => {
                let _ = r.read_byte()?;
            }
            0xFC => {
                let sub = r.read_u32()?;
                if sub <= 7 {
                    return Err(AbiError::new(
                        Status::ErrNonDeterministic,
                        format!("forbidden unsealed-nan-float-ops trunc_sat 0xFC {sub}"),
                    ));
                }
                match sub {
                    8 | 10 | 12 | 14 => {
                        let _ = r.read_u32()?;
                        let _ = r.read_u32()?;
                    }
                    9 | 11 | 13 | 15..=17 => {
                        let _ = r.read_u32()?;
                    }
                    _ => {}
                }
            }
            0xFD => {
                let sub = r.read_u32()?;
                if sub >= 0x100 {
                    return Err(AbiError::new(
                        Status::ErrNonDeterministic,
                        format!("forbidden relaxed-simd instruction 0xFD 0x{sub:x}"),
                    ));
                }
                return Err(AbiError::new(
                    Status::ErrNonDeterministic,
                    format!("SIMD instruction 0xFD 0x{sub:x} disallowed in strict integer subset"),
                ));
            }
            0xFE => {
                return Err(AbiError::new(
                    Status::ErrNonDeterministic,
                    "forbidden threads/atomic instruction prefix 0xFE",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn eval_const_expr(bytes: &[u8]) -> Result<i64, AbiError> {
    let mut r = Reader { b: bytes, pos: 0 };
    let op = r.read_byte()?;
    let val = match op {
        0x41 => r.read_s32()? as i64,
        0x42 => r.read_s64()?,
        _ => {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!("unsupported const expr opcode 0x{op:02x}"),
            ));
        }
    };
    Ok(val)
}

// ── Deterministic metered Core 2.0 integer WASM interpreter ───────────────

/// Deterministic metered `hanzo_vm_wasm_v1` host.
pub struct WasmVm {
    module: ParsedModule,
    memory: Vec<u8>,
    globals: Vec<i64>,
    last_fuel_used: u64,
}

impl WasmVm {
    pub fn load(wasm_bytes: &[u8], max_fuel_per_block: u64) -> Result<Self, AbiError> {
        let module = parse_and_validate(wasm_bytes, max_fuel_per_block)?;
        let mut vm = Self { memory: Vec::new(), globals: Vec::new(), module, last_fuel_used: 0 };
        vm.reset_instance();
        Ok(vm)
    }

    pub fn info(&self) -> &WasmValidationInfo {
        &self.module.info
    }

    pub fn last_fuel_used(&self) -> u64 {
        self.last_fuel_used
    }

    fn reset_instance(&mut self) {
        self.memory = vec![0u8; self.module.initial_mem_pages.max(1) * 65536];
        for seg in &self.module.data_segs {
            if seg.offset + seg.bytes.len() <= self.memory.len() {
                self.memory[seg.offset..seg.offset + seg.bytes.len()].copy_from_slice(&seg.bytes);
            }
        }
        self.globals = self.module.globals.iter().map(|g| g.init).collect();
    }

    /// Execute an `HVM1` envelope against the corresponding `hanzo_vm_wasm_v1`
    /// export with exact fuel accounting and transactional KV + memory rollback
    /// on `Status::ErrOutOfFuel` (`8`) or any non-OK status.
    pub fn call(
        &mut self,
        backend: &dyn HostBackend,
        req: &Envelope,
    ) -> Result<Envelope, AbiError> {
        let raw_req = req.encode();
        let decoded = Envelope::decode(&raw_req)?;
        let op = Opcode::from_u16(decoded.header.opcode)
            .ok_or_else(|| AbiError::new(Status::ErrInvalidOpcode, "invalid opcode"))?;

        let export_name = match op {
            Opcode::Init => "hanzo_vm_init",
            Opcode::VerifyBlock => "hanzo_vm_verify_block",
            Opcode::BuildBlock => "hanzo_vm_build_block",
            Opcode::StateRoot => "hanzo_vm_state_root",
            Opcode::SnapshotExport => "hanzo_vm_snapshot_export",
            Opcode::SnapshotImport => "hanzo_vm_snapshot_import",
            Opcode::Shutdown => {
                return Ok(Envelope::new(
                    Opcode::Shutdown,
                    0,
                    decoded.header.evm_chain_id,
                    Vec::new(),
                ));
            }
        };

        let saved_memory = self.memory.clone();
        let saved_globals = self.globals.clone();
        let mut overlay = TxOverlay::new(backend);
        let mut fuel_used: u64 = 0;
        let max_fuel = self.module.info.max_fuel_per_block;

        let res = (|| -> Result<Envelope, AbiError> {
            let alloc_idx = self.export_func_idx("hanzo_vm_alloc")?;
            let free_idx = self.export_func_idx("hanzo_vm_free")?;
            let op_idx = self.export_func_idx(export_name)?;

            let alloc_ret = self.exec_func(
                alloc_idx,
                &[(raw_req.len() + 8) as i64],
                &mut overlay,
                &mut fuel_used,
                max_fuel,
            )?;
            let base_ptr = alloc_ret.first().copied().unwrap_or(0) as usize;
            let out_meta_ptr = base_ptr + raw_req.len();
            if out_meta_ptr + 8 > self.memory.len() {
                return Err(AbiError::new(
                    Status::ErrBadFrame,
                    "wasm alloc out of linear memory bounds",
                ));
            }
            self.memory[base_ptr..base_ptr + raw_req.len()].copy_from_slice(&raw_req);

            let op_ret = self.exec_func(
                op_idx,
                &[
                    base_ptr as i64,
                    raw_req.len() as i64,
                    out_meta_ptr as i64,
                    (out_meta_ptr + 4) as i64,
                ],
                &mut overlay,
                &mut fuel_used,
                max_fuel,
            )?;
            let status = Status::from_i32(op_ret.first().copied().unwrap_or(4) as i32);

            let resp_ptr =
                u32::from_le_bytes(self.memory[out_meta_ptr..out_meta_ptr + 4].try_into().unwrap())
                    as usize;
            let resp_len = u32::from_le_bytes(
                self.memory[out_meta_ptr + 4..out_meta_ptr + 8].try_into().unwrap(),
            ) as usize;

            let raw_resp = if resp_len > 0 && resp_ptr + resp_len <= self.memory.len() {
                let bytes = self.memory[resp_ptr..resp_ptr + resp_len].to_vec();
                let _ = self.exec_func(
                    free_idx,
                    &[resp_ptr as i64, resp_len as i64],
                    &mut overlay,
                    &mut fuel_used,
                    max_fuel,
                );
                bytes
            } else {
                Vec::new()
            };
            let _ = self.exec_func(
                free_idx,
                &[base_ptr as i64, (raw_req.len() + 8) as i64],
                &mut overlay,
                &mut fuel_used,
                max_fuel,
            );

            if status != Status::Ok {
                return Err(AbiError::new(
                    status,
                    format!("wasm {export_name} returned status {status:?}"),
                ));
            }
            if raw_resp.is_empty() {
                Ok(Envelope::new(op, 0, decoded.header.evm_chain_id, Vec::new()))
            } else {
                Envelope::decode(&raw_resp)
            }
        })();

        self.last_fuel_used = fuel_used;
        match res {
            Ok(env) => {
                overlay.commit()?;
                Ok(env)
            }
            Err(e) => {
                // Atomic rollback of linear memory, globals, and KV overlay!
                self.memory = saved_memory;
                self.globals = saved_globals;
                Err(e)
            }
        }
    }

    fn export_func_idx(&self, name: &str) -> Result<u32, AbiError> {
        let Some(&(kind, idx)) = self.module.exports.get(name) else {
            return Err(AbiError::new(Status::ErrBadFrame, format!("missing export {name:?}")));
        };
        if kind != 0x00 {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!("export {name:?} is not a function"),
            ));
        }
        Ok(idx)
    }

    fn exec_func(
        &mut self,
        func_idx: u32,
        args: &[i64],
        overlay: &mut TxOverlay<'_>,
        fuel_used: &mut u64,
        max_fuel: u64,
    ) -> Result<Vec<i64>, AbiError> {
        let num_imports = self.module.imports.len() as u32;
        if func_idx < num_imports {
            return self.exec_host_import(func_idx as usize, args, overlay);
        }
        let def_idx = (func_idx - num_imports) as usize;
        let def = self
            .module
            .funcs
            .get(def_idx)
            .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "func index out of range"))?
            .clone();
        let ftype = self
            .module
            .types
            .get(def.type_idx as usize)
            .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "type index out of range"))?
            .clone();

        let mut locals = Vec::with_capacity(args.len() + def.locals.len());
        locals.extend_from_slice(args);
        locals.resize(args.len() + def.locals.len(), 0i64);

        let body = &def.body;
        let targets = compute_branch_targets(body)?;
        let mut stack: Vec<i64> = Vec::new();
        let mut frames: Vec<ControlFrame> =
            vec![ControlFrame { kind: FrameKind::Function, start_pc: 0, end_pc: body.len() }];
        let mut pc = 0usize;

        while pc < body.len() {
            let op_pc = pc;
            let op = body[pc];
            pc += 1;

            // Count every executed non-structural instruction (matches Go basic-block fuel)
            if op != 0x05 && op != 0x0B {
                *fuel_used += 1;
                if *fuel_used > max_fuel {
                    return Err(AbiError::new(
                        Status::ErrOutOfFuel,
                        format!("fuel exhausted ({fuel_used} > {max_fuel})"),
                    ));
                }
            }

            match op {
                0x00 => {
                    return Err(AbiError::new(Status::ErrVerifyFailed, "wasm unreachable trap"));
                }
                0x01 => {} // nop
                0x02 => {
                    // block
                    skip_block_type(body, &mut pc)?;
                    let end_pc = *targets
                        .end_of
                        .get(&op_pc)
                        .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "unmatched block"))?;
                    frames.push(ControlFrame { kind: FrameKind::Block, start_pc: pc, end_pc });
                }
                0x03 => {
                    // loop
                    skip_block_type(body, &mut pc)?;
                    let end_pc = *targets
                        .end_of
                        .get(&op_pc)
                        .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "unmatched loop"))?;
                    frames.push(ControlFrame { kind: FrameKind::Loop, start_pc: pc, end_pc });
                }
                0x04 => {
                    // if
                    skip_block_type(body, &mut pc)?;
                    let end_pc = *targets
                        .end_of
                        .get(&op_pc)
                        .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "unmatched if"))?;
                    let cond = pop(&mut stack)? as i32;
                    if cond != 0 {
                        frames.push(ControlFrame { kind: FrameKind::If, start_pc: pc, end_pc });
                    } else if let Some(&else_pc) = targets.else_of.get(&op_pc) {
                        frames.push(ControlFrame {
                            kind: FrameKind::If,
                            start_pc: else_pc + 1,
                            end_pc,
                        });
                        pc = else_pc + 1;
                    } else {
                        pc = end_pc + 1;
                    }
                }
                0x05 => {
                    // else reached from end of then-branch -> jump to end
                    let frame = frames.pop().ok_or_else(|| {
                        AbiError::new(Status::ErrBadFrame, "else without control frame")
                    })?;
                    pc = frame.end_pc + 1;
                }
                0x0B => {
                    // end
                    frames.pop();
                    if frames.is_empty() {
                        break;
                    }
                }
                0x0C => {
                    // br l
                    let depth = read_u32_at(body, &mut pc)? as usize;
                    pc = branch(&mut frames, depth)?;
                }
                0x0D => {
                    // br_if l
                    let depth = read_u32_at(body, &mut pc)? as usize;
                    let cond = pop(&mut stack)? as i32;
                    if cond != 0 {
                        pc = branch(&mut frames, depth)?;
                    }
                }
                0x0F => break, // return
                0x10 => {
                    // call
                    let callee = read_u32_at(body, &mut pc)?;
                    let callee_type_idx = if (callee as usize) < self.module.imports.len() {
                        self.module.imports[callee as usize].type_idx
                    } else {
                        self.module.funcs[callee as usize - self.module.imports.len()].type_idx
                    };
                    let n_params = self.module.types[callee_type_idx as usize].params.len();
                    let split = stack.len().saturating_sub(n_params);
                    let call_args: Vec<i64> = stack.drain(split..).collect();
                    let rets = self.exec_func(callee, &call_args, overlay, fuel_used, max_fuel)?;
                    stack.extend(rets);
                }
                0x1A => {
                    pop(&mut stack)?;
                }
                0x1B => {
                    let c = pop(&mut stack)? as i32;
                    let v2 = pop(&mut stack)?;
                    let v1 = pop(&mut stack)?;
                    stack.push(if c != 0 { v1 } else { v2 });
                }
                0x20 => {
                    let idx = read_u32_at(body, &mut pc)? as usize;
                    stack.push(locals[idx]);
                }
                0x21 => {
                    let idx = read_u32_at(body, &mut pc)? as usize;
                    locals[idx] = pop(&mut stack)?;
                }
                0x22 => {
                    let idx = read_u32_at(body, &mut pc)? as usize;
                    let v = *stack
                        .last()
                        .ok_or_else(|| AbiError::new(Status::ErrBadFrame, "stack underflow"))?;
                    locals[idx] = v;
                }
                0x23 => {
                    let idx = read_u32_at(body, &mut pc)? as usize;
                    stack.push(self.globals[idx]);
                }
                0x24 => {
                    let idx = read_u32_at(body, &mut pc)? as usize;
                    if !self.module.globals[idx].mutable {
                        return Err(AbiError::new(Status::ErrBadFrame, "immutable global set"));
                    }
                    self.globals[idx] = pop(&mut stack)?;
                }
                0x28 => {
                    // i32.load
                    let _align = read_u32_at(body, &mut pc)?;
                    let off = read_u32_at(body, &mut pc)? as usize;
                    let addr = (pop(&mut stack)? as u32) as usize + off;
                    if addr + 4 > self.memory.len() {
                        return Err(AbiError::new(Status::ErrVerifyFailed, "memory OOB load"));
                    }
                    let v = i32::from_le_bytes(self.memory[addr..addr + 4].try_into().unwrap());
                    stack.push(v as i64);
                }
                0x2D => {
                    // i32.load8_u
                    let _align = read_u32_at(body, &mut pc)?;
                    let off = read_u32_at(body, &mut pc)? as usize;
                    let addr = (pop(&mut stack)? as u32) as usize + off;
                    if addr + 1 > self.memory.len() {
                        return Err(AbiError::new(Status::ErrVerifyFailed, "memory OOB load8_u"));
                    }
                    stack.push(self.memory[addr] as i64);
                }
                0x36 => {
                    // i32.store
                    let _align = read_u32_at(body, &mut pc)?;
                    let off = read_u32_at(body, &mut pc)? as usize;
                    let val = pop(&mut stack)? as i32;
                    let addr = (pop(&mut stack)? as u32) as usize + off;
                    if addr + 4 > self.memory.len() {
                        return Err(AbiError::new(Status::ErrVerifyFailed, "memory OOB store"));
                    }
                    self.memory[addr..addr + 4].copy_from_slice(&val.to_le_bytes());
                }
                0x3A => {
                    // i32.store8
                    let _align = read_u32_at(body, &mut pc)?;
                    let off = read_u32_at(body, &mut pc)? as usize;
                    let val = pop(&mut stack)? as u8;
                    let addr = (pop(&mut stack)? as u32) as usize + off;
                    if addr + 1 > self.memory.len() {
                        return Err(AbiError::new(Status::ErrVerifyFailed, "memory OOB store8"));
                    }
                    self.memory[addr] = val;
                }
                0x41 => {
                    let v = read_s32_at(body, &mut pc)?;
                    stack.push(v as i64);
                }
                0x42 => {
                    let v = read_s64_at(body, &mut pc)?;
                    stack.push(v);
                }
                // i32 comparisons
                0x45 => {
                    let a = pop(&mut stack)? as i32;
                    stack.push(i64::from(a == 0));
                }
                0x46 => bin_i32(&mut stack, |a, b| i32::from(a == b))?,
                0x47 => bin_i32(&mut stack, |a, b| i32::from(a != b))?,
                0x48 => bin_i32(&mut stack, |a, b| i32::from(a < b))?,
                0x49 => bin_i32(&mut stack, |a, b| i32::from((a as u32) < (b as u32)))?,
                0x4A => bin_i32(&mut stack, |a, b| i32::from(a > b))?,
                0x4B => bin_i32(&mut stack, |a, b| i32::from((a as u32) > (b as u32)))?,
                0x4C => bin_i32(&mut stack, |a, b| i32::from(a <= b))?,
                0x4D => bin_i32(&mut stack, |a, b| i32::from((a as u32) <= (b as u32)))?,
                0x4E => bin_i32(&mut stack, |a, b| i32::from(a >= b))?,
                0x4F => bin_i32(&mut stack, |a, b| i32::from((a as u32) >= (b as u32)))?,
                // i32 arithmetic & bitwise
                0x6A => bin_i32(&mut stack, |a, b| a.wrapping_add(b))?,
                0x6B => bin_i32(&mut stack, |a, b| a.wrapping_sub(b))?,
                0x6C => bin_i32(&mut stack, |a, b| a.wrapping_mul(b))?,
                0x71 => bin_i32(&mut stack, |a, b| a & b)?,
                0x72 => bin_i32(&mut stack, |a, b| a | b)?,
                0x73 => bin_i32(&mut stack, |a, b| a ^ b)?,
                0x74 => bin_i32(&mut stack, |a, b| a.wrapping_shl(b as u32))?,
                0x75 => bin_i32(&mut stack, |a, b| a.wrapping_shr(b as u32))?,
                0x76 => bin_i32(&mut stack, |a, b| ((a as u32).wrapping_shr(b as u32)) as i32)?,
                _ => {
                    return Err(AbiError::new(
                        Status::ErrVerifyFailed,
                        format!("unsupported wasm opcode 0x{op:02x}"),
                    ));
                }
            }
        }

        let n_res = ftype.results.len();
        let split = stack.len().saturating_sub(n_res);
        Ok(stack.drain(split..).collect())
    }

    fn exec_host_import(
        &mut self,
        imp_idx: usize,
        args: &[i64],
        overlay: &mut TxOverlay<'_>,
    ) -> Result<Vec<i64>, AbiError> {
        let name = self.module.imports[imp_idx].name.as_str();
        match name {
            "kv_get" => {
                let (kp, kl, op, oc) = (
                    args[0] as u32 as usize,
                    args[1] as u32 as usize,
                    args[2] as u32 as usize,
                    args[3] as u32 as usize,
                );
                if kp + kl > self.memory.len() || op + oc > self.memory.len() {
                    return Ok(vec![-2]);
                }
                let key = self.memory[kp..kp + kl].to_vec();
                match overlay.kv_get(&key)? {
                    None => Ok(vec![-1]),
                    Some(v) => {
                        if v.len() > oc {
                            return Ok(vec![-3]);
                        }
                        self.memory[op..op + v.len()].copy_from_slice(&v);
                        Ok(vec![v.len() as i64])
                    }
                }
            }
            "kv_put" => {
                let (kp, kl, vp, vl) = (
                    args[0] as u32 as usize,
                    args[1] as u32 as usize,
                    args[2] as u32 as usize,
                    args[3] as u32 as usize,
                );
                if kp + kl > self.memory.len() || vp + vl > self.memory.len() {
                    return Ok(vec![Status::ErrBadFrame as i64]);
                }
                let key = self.memory[kp..kp + kl].to_vec();
                let val = self.memory[vp..vp + vl].to_vec();
                overlay.kv_put(&key, &val);
                Ok(vec![Status::Ok as i64])
            }
            "kv_del" => {
                let (kp, kl) = (args[0] as u32 as usize, args[1] as u32 as usize);
                if kp + kl > self.memory.len() {
                    return Ok(vec![Status::ErrBadFrame as i64]);
                }
                let key = self.memory[kp..kp + kl].to_vec();
                overlay.kv_del(&key);
                Ok(vec![Status::Ok as i64])
            }
            "sha3_256" => {
                let (dp, dl, op) =
                    (args[0] as u32 as usize, args[1] as u32 as usize, args[2] as u32 as usize);
                if dp + dl > self.memory.len() || op + 32 > self.memory.len() {
                    return Ok(vec![Status::ErrBadFrame as i64]);
                }
                let sum = sha3_256(&self.memory[dp..dp + dl]);
                self.memory[op..op + 32].copy_from_slice(&sum);
                Ok(vec![Status::Ok as i64])
            }
            "verify_mldsa65" => {
                let (pkp, pkl, mp, ml, sp, sl) = (
                    args[0] as u32 as usize,
                    args[1] as u32 as usize,
                    args[2] as u32 as usize,
                    args[3] as u32 as usize,
                    args[4] as u32 as usize,
                    args[5] as u32 as usize,
                );
                if pkp + pkl > self.memory.len()
                    || mp + ml > self.memory.len()
                    || sp + sl > self.memory.len()
                {
                    return Ok(vec![0]);
                }
                let ok = overlay.verify_mldsa65(
                    &self.memory[pkp..pkp + pkl],
                    &self.memory[mp..mp + ml],
                    &self.memory[sp..sp + sl],
                );
                Ok(vec![i64::from(ok)])
            }
            "emit_warp" => {
                let (pp, pl) = (args[0] as u32 as usize, args[1] as u32 as usize);
                if pp + pl > self.memory.len() {
                    return Ok(vec![Status::ErrBadFrame as i64]);
                }
                let payload = self.memory[pp..pp + pl].to_vec();
                overlay.emit_warp(&payload);
                Ok(vec![Status::Ok as i64])
            }
            _ => Err(AbiError::new(
                Status::ErrNonDeterministic,
                format!("unknown host import {name:?}"),
            )),
        }
    }
}

#[derive(Clone, Copy)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
}

#[derive(Clone, Copy)]
struct ControlFrame {
    kind: FrameKind,
    start_pc: usize,
    end_pc: usize,
}

struct BranchTargets {
    end_of: BTreeMap<usize, usize>,
    else_of: BTreeMap<usize, usize>,
}

fn compute_branch_targets(body: &[u8]) -> Result<BranchTargets, AbiError> {
    let mut end_of = BTreeMap::new();
    let mut else_of = BTreeMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut r = Reader { b: body, pos: 0 };
    while r.pos < r.b.len() {
        let op_pc = r.pos;
        let op = r.read_byte()?;
        match op {
            0x02..=0x04 => {
                let bt = r.read_byte()?;
                if !matches!(bt, 0x40 | 0x7F | 0x7E | 0x7B | 0x70 | 0x6F) {
                    r.pos -= 1;
                    let _ = r.read_s64()?;
                }
                stack.push(op_pc);
            }
            0x05 => {
                if let Some(&open_pc) = stack.last() {
                    else_of.insert(open_pc, op_pc);
                }
            }
            0x0B => {
                if let Some(open_pc) = stack.pop() {
                    end_of.insert(open_pc, op_pc);
                }
            }
            0x0C | 0x0D | 0x10 | 0x20..=0x26 | 0xD2 => {
                let _ = r.read_u32()?;
            }
            0x0E => {
                let cnt = r.read_u32()?;
                for _ in 0..=cnt {
                    let _ = r.read_u32()?;
                }
            }
            0x11 => {
                let _ = r.read_u32()?;
                let _ = r.read_u32()?;
            }
            0x28..=0x29 | 0x2C..=0x37 | 0x3A..=0x3E => {
                let _ = r.read_u32()?;
                let _ = r.read_u32()?;
            }
            0x3F | 0x40 | 0xD0 => {
                let _ = r.read_byte()?;
            }
            0x41 => {
                let _ = r.read_s32()?;
            }
            0x42 => {
                let _ = r.read_s64()?;
            }
            _ => {}
        }
    }
    Ok(BranchTargets { end_of, else_of })
}

fn branch(frames: &mut Vec<ControlFrame>, depth: usize) -> Result<usize, AbiError> {
    if depth >= frames.len() {
        return Err(AbiError::new(Status::ErrBadFrame, "branch depth out of bounds"));
    }
    let target_idx = frames.len() - 1 - depth;
    let target = frames[target_idx];
    match target.kind {
        FrameKind::Loop => {
            frames.truncate(target_idx + 1);
            Ok(target.start_pc)
        }
        FrameKind::Block | FrameKind::If | FrameKind::Function => {
            frames.truncate(target_idx);
            Ok(target.end_pc + 1)
        }
    }
}

fn pop(stack: &mut Vec<i64>) -> Result<i64, AbiError> {
    stack.pop().ok_or_else(|| AbiError::new(Status::ErrBadFrame, "wasm stack underflow"))
}

fn bin_i32(stack: &mut Vec<i64>, f: impl FnOnce(i32, i32) -> i32) -> Result<(), AbiError> {
    let b = pop(stack)? as i32;
    let a = pop(stack)? as i32;
    stack.push(f(a, b) as i64);
    Ok(())
}

fn skip_block_type(body: &[u8], pc: &mut usize) -> Result<(), AbiError> {
    let mut r = Reader { b: body, pos: *pc };
    let bt = r.read_byte()?;
    if !matches!(bt, 0x40 | 0x7F | 0x7E | 0x7B | 0x70 | 0x6F) {
        r.pos -= 1;
        let _ = r.read_s64()?;
    }
    *pc = r.pos;
    Ok(())
}

fn read_u32_at(body: &[u8], pc: &mut usize) -> Result<u32, AbiError> {
    let mut r = Reader { b: body, pos: *pc };
    let v = r.read_u32()?;
    *pc = r.pos;
    Ok(v)
}

fn read_s32_at(body: &[u8], pc: &mut usize) -> Result<i32, AbiError> {
    let mut r = Reader { b: body, pos: *pc };
    let v = r.read_s32()?;
    *pc = r.pos;
    Ok(v)
}

fn read_s64_at(body: &[u8], pc: &mut usize) -> Result<i64, AbiError> {
    let mut r = Reader { b: body, pos: *pc };
    let v = r.read_s64()?;
    *pc = r.pos;
    Ok(v)
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_byte(&mut self) -> Result<u8, AbiError> {
        if self.pos >= self.b.len() {
            return Err(AbiError::new(Status::ErrBadFrame, "unexpected EOF in wasm binary"));
        }
        let v = self.b[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_u32(&mut self) -> Result<u32, AbiError> {
        let mut res = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.read_byte()?;
            res |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(res);
            }
            shift += 7;
            if shift >= 35 {
                return Err(AbiError::new(Status::ErrBadFrame, "malformed u32 LEB128"));
            }
        }
    }

    fn read_s32(&mut self) -> Result<i32, AbiError> {
        let mut res = 0i32;
        let mut shift = 0u32;
        let mut b;
        loop {
            b = self.read_byte()?;
            res |= i32::from(b & 0x7F) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                break;
            }
            if shift >= 35 {
                return Err(AbiError::new(Status::ErrBadFrame, "malformed s32 LEB128"));
            }
        }
        if shift < 32 && (b & 0x40) != 0 {
            res |= !0i32 << shift;
        }
        Ok(res)
    }

    fn read_s64(&mut self) -> Result<i64, AbiError> {
        let mut res = 0i64;
        let mut shift = 0u32;
        let mut b;
        loop {
            b = self.read_byte()?;
            res |= i64::from(b & 0x7F) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                break;
            }
            if shift >= 70 {
                return Err(AbiError::new(Status::ErrBadFrame, "malformed s64 LEB128"));
            }
        }
        if shift < 64 && (b & 0x40) != 0 {
            res |= !0i64 << shift;
        }
        Ok(res)
    }

    fn read_name(&mut self) -> Result<String, AbiError> {
        let n = self.read_u32()? as usize;
        if self.pos + n > self.b.len() {
            return Err(AbiError::new(Status::ErrBadFrame, "truncated wasm utf8 name"));
        }
        let s = std::str::from_utf8(&self.b[self.pos..self.pos + n])
            .map_err(|_| AbiError::new(Status::ErrBadFrame, "invalid utf8 in wasm name"))?
            .to_string();
        self.pos += n;
        Ok(s)
    }
}
