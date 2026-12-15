// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Joint HIP-1484 / LP-0180 / ZIP-0821 versioned VM C ABI (`hanzo_vm_abi_v1`).
//!
//! Provides:
//! - Canonical 24-byte big-endian `HVM1` envelope framing codec and SHA3-256 digests.
//! - Exact C99 FFI types (`HanzoVmBufV1`, `HanzoVmHostV1`, `HanzoVmVtableV1`).
//! - Native in-process shared-library (`dlopen`) VM host loader with zero unwinding
//!   across FFI boundaries.
//! - Deterministic sorted-KV state root and transactional overlay backend.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_void, CStr, CString};
use std::fmt;
use std::path::Path;
use std::ptr;
use std::sync::Mutex;

use sha3::{Digest, Sha3_256};

/// 4-byte ASCII magic `"HVM1"` (`0x48564D31`).
pub const ABI_MAGIC: u32 = 0x4856_4D31;

/// Canonical v1 ABI version.
pub const ABI_VERSION: u16 = 1;

/// Fixed 24-byte big-endian HVM1 header length.
pub const HEADER_SIZE: usize = 24;

/// Bit 0: canonical deterministic execution mode.
pub const FLAG_CANONICAL_EXEC: u32 = 0x0000_0001;

/// Bitmask of recognized v1 flags. Any set bit outside this mask (including bit 31)
/// MUST return `Status::ErrNonDeterministic` (`16`) without mutating state.
pub const FLAGS_KNOWN_MASK: u32 = FLAG_CANONICAL_EXEC;

/// Reserved bit 31 deterministic-only guard.
pub const FLAG_NON_DETERMINISTIC_GUARD: u32 = 0x8000_0000;

/// Default per-block WASM instruction fuel limit (HIP-1484 Section 3.2).
pub const DEFAULT_MAX_FUEL_PER_BLOCK: u64 = 50_000_000;

/// Sole permitted host import module name for `hanzo_vm_wasm_v1`.
pub const WASM_REQUIRED_IMPORTS_MODULE: &str = "hanzo_vm_host_v1";

/// Canonical ordered list of 9 required `hanzo_vm_wasm_v1` module exports.
pub const WASM_REQUIRED_EXPORTS: [&str; 9] = [
    "memory",
    "hanzo_vm_alloc",
    "hanzo_vm_free",
    "hanzo_vm_init",
    "hanzo_vm_verify_block",
    "hanzo_vm_build_block",
    "hanzo_vm_state_root",
    "hanzo_vm_snapshot_export",
    "hanzo_vm_snapshot_import",
];

/// v1 VM ABI opcodes (HIP-1484 Section 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Opcode {
    Init = 1,
    VerifyBlock = 2,
    BuildBlock = 3,
    StateRoot = 4,
    SnapshotExport = 5,
    SnapshotImport = 6,
    Shutdown = 7,
}

impl Opcode {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Init),
            2 => Some(Self::VerifyBlock),
            3 => Some(Self::BuildBlock),
            4 => Some(Self::StateRoot),
            5 => Some(Self::SnapshotExport),
            6 => Some(Self::SnapshotImport),
            7 => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// v1 VM ABI status codes (HIP-1484 Section 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Status {
    Ok = 0,
    ErrInvalidMagic = 1,
    ErrUnsupportedVer = 2,
    ErrInvalidOpcode = 3,
    ErrBadFrame = 4,
    ErrDomainMismatch = 5,
    ErrStateDivergence = 6,
    ErrVerifyFailed = 7,
    ErrOutOfFuel = 8,
    ErrSnapshotCorrupt = 9,
    ErrNonDeterministic = 16,
}

impl Status {
    pub fn from_i32(v: i32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::ErrInvalidMagic,
            2 => Self::ErrUnsupportedVer,
            3 => Self::ErrInvalidOpcode,
            4 => Self::ErrBadFrame,
            5 => Self::ErrDomainMismatch,
            6 => Self::ErrStateDivergence,
            7 => Self::ErrVerifyFailed,
            8 => Self::ErrOutOfFuel,
            9 => Self::ErrSnapshotCorrupt,
            16 => Self::ErrNonDeterministic,
            _ => Self::ErrBadFrame,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbiError {
    pub status: Status,
    pub reason: String,
}

impl AbiError {
    pub fn new(status: Status, reason: impl Into<String>) -> Self {
        Self { status, reason: reason.into() }
    }
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({}): {}", self.status, self.status as i32, self.reason)
    }
}

impl std::error::Error for AbiError {}

/// Decoded 24-byte big-endian `HVM1` envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub magic: u32,
    pub abi_version: u16,
    pub opcode: u16,
    pub flags: u32,
    pub evm_chain_id: u64,
    pub payload_len: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_be_bytes());
        out[4..6].copy_from_slice(&self.abi_version.to_be_bytes());
        out[6..8].copy_from_slice(&self.opcode.to_be_bytes());
        out[8..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..20].copy_from_slice(&self.evm_chain_id.to_be_bytes());
        out[20..24].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }

    pub fn validate(&self) -> Status {
        if self.magic != ABI_MAGIC {
            return Status::ErrInvalidMagic;
        }
        if self.abi_version != ABI_VERSION {
            return Status::ErrUnsupportedVer;
        }
        if Opcode::from_u16(self.opcode).is_none() {
            return Status::ErrInvalidOpcode;
        }
        if (self.flags & !FLAGS_KNOWN_MASK) != 0 {
            return Status::ErrNonDeterministic;
        }
        Status::Ok
    }
}

/// Complete `HVM1` envelope (24-byte header + payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub header: Header,
    pub payload: Vec<u8>,
}

impl Envelope {
    pub fn new(opcode: Opcode, flags: u32, evm_chain_id: u64, payload: Vec<u8>) -> Self {
        let payload_len = payload.len() as u32;
        Self {
            header: Header {
                magic: ABI_MAGIC,
                abi_version: ABI_VERSION,
                opcode: opcode as u16,
                flags,
                evm_chain_id,
                payload_len,
            },
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut h = self.header;
        if h.magic == 0 {
            h.magic = ABI_MAGIC;
        }
        if h.abi_version == 0 {
            h.abi_version = ABI_VERSION;
        }
        h.payload_len = self.payload.len() as u32;
        let mut out = Vec::with_capacity(HEADER_SIZE + self.payload.len());
        out.extend_from_slice(&h.encode());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn sha3_256(&self) -> [u8; 32] {
        sha3_256(&self.encode())
    }

    pub fn decode(raw: &[u8]) -> Result<Self, AbiError> {
        if raw.len() < HEADER_SIZE {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!("frame too short: {} < {}", raw.len(), HEADER_SIZE),
            ));
        }
        let header = Header {
            magic: u32::from_be_bytes(raw[0..4].try_into().unwrap()),
            abi_version: u16::from_be_bytes(raw[4..6].try_into().unwrap()),
            opcode: u16::from_be_bytes(raw[6..8].try_into().unwrap()),
            flags: u32::from_be_bytes(raw[8..12].try_into().unwrap()),
            evm_chain_id: u64::from_be_bytes(raw[12..20].try_into().unwrap()),
            payload_len: u32::from_be_bytes(raw[20..24].try_into().unwrap()),
        };
        let st = header.validate();
        if st != Status::Ok {
            return Err(AbiError::new(
                st,
                format!(
                    "invalid header (magic=0x{:08x} ver={} op={} flags=0x{:08x})",
                    header.magic, header.abi_version, header.opcode, header.flags
                ),
            ));
        }
        if HEADER_SIZE + (header.payload_len as usize) != raw.len() {
            return Err(AbiError::new(
                Status::ErrBadFrame,
                format!(
                    "payload length mismatch: header={} actual={}",
                    header.payload_len,
                    raw.len() - HEADER_SIZE
                ),
            ));
        }
        Ok(Self { header, payload: raw[HEADER_SIZE..].to_vec() })
    }
}

/// FIPS 202 SHA3-256 helper.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Canonical sorted-KV SHA3-256 state root (HIP-1484 Section 3.3 #2 & #4).
pub fn compute_state_root(evm_chain_id: u64, kv: &BTreeMap<Vec<u8>, Vec<u8>>) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"hanzo/vm-state-root/v1\0");
    h.update(evm_chain_id.to_be_bytes());
    h.update((kv.len() as u32).to_be_bytes());
    for (k, v) in kv {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
        h.update((v.len() as u32).to_be_bytes());
        h.update(v);
    }
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HIP-1484 Section 2.2 `vmAbiEnvelope` domain separator.
pub fn compute_envelope_domain_separator(
    family: &str,
    environment: &str,
    evm_chain_id: u64,
    genesis_sha3_256: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"hanzo/vm-abi/v1\0");
    h.update(family.as_bytes());
    h.update([0u8]);
    h.update(environment.as_bytes());
    h.update([0u8]);
    h.update(evm_chain_id.to_be_bytes());
    h.update(genesis_sha3_256);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HIP-1484 Section 3.2 `hanzo_vm_wasm_v1` manifest preimage & SHA3-256 commitment.
pub fn compute_wasm_manifest(
    max_fuel_per_block: u64,
    module_sha3_256: &[u8; 32],
) -> (Vec<u8>, [u8; 32]) {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"hanzo/vm-wasm-manifest/v1\0");
    preimage.extend_from_slice(&max_fuel_per_block.to_be_bytes());
    preimage.extend_from_slice(module_sha3_256);
    for (i, name) in WASM_REQUIRED_EXPORTS.iter().enumerate() {
        preimage.extend_from_slice(name.as_bytes());
        if i + 1 < WASM_REQUIRED_EXPORTS.len() {
            preimage.push(0);
        }
    }
    let digest = sha3_256(&preimage);
    (preimage, digest)
}

// ── Host backend + transactional overlay ──────────────────────────────────

pub trait HostBackend: Send + Sync {
    fn kv_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AbiError>;
    fn kv_put(&self, key: &[u8], val: &[u8]) -> Result<(), AbiError>;
    fn kv_del(&self, key: &[u8]) -> Result<(), AbiError>;
    fn emit_warp(&self, payload: &[u8]) -> Result<(), AbiError>;
    fn verify_mldsa65(&self, pub_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        pub_key.len() == 1952 && sig.len() == 3309 && !msg.is_empty()
    }
}

/// Deterministic in-memory `HostBackend` backed by a `BTreeMap` (unsigned
/// lexicographic key order).
#[derive(Default)]
pub struct MemHost {
    inner: Mutex<MemHostInner>,
}

#[derive(Default)]
struct MemHostInner {
    kv: BTreeMap<Vec<u8>, Vec<u8>>,
    warp_msgs: Vec<Vec<u8>>,
}

impl MemHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state_root(&self, evm_chain_id: u64) -> [u8; 32] {
        let g = self.inner.lock().unwrap();
        compute_state_root(evm_chain_id, &g.kv)
    }

    pub fn snapshot_map(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.inner.lock().unwrap().kv.clone()
    }

    pub fn warp_messages(&self) -> Vec<Vec<u8>> {
        self.inner.lock().unwrap().warp_msgs.clone()
    }
}

impl HostBackend for MemHost {
    fn kv_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AbiError> {
        Ok(self.inner.lock().unwrap().kv.get(key).cloned())
    }

    fn kv_put(&self, key: &[u8], val: &[u8]) -> Result<(), AbiError> {
        self.inner.lock().unwrap().kv.insert(key.to_vec(), val.to_vec());
        Ok(())
    }

    fn kv_del(&self, key: &[u8]) -> Result<(), AbiError> {
        self.inner.lock().unwrap().kv.remove(key);
        Ok(())
    }

    fn emit_warp(&self, payload: &[u8]) -> Result<(), AbiError> {
        self.inner.lock().unwrap().warp_msgs.push(payload.to_vec());
        Ok(())
    }
}

/// Transactional staging overlay over a `HostBackend`. Discarded on error or OOF.
pub struct TxOverlay<'a> {
    base: &'a dyn HostBackend,
    puts: BTreeMap<Vec<u8>, Vec<u8>>,
    dels: BTreeSet<Vec<u8>>,
    warps: Vec<Vec<u8>>,
}

impl<'a> TxOverlay<'a> {
    pub fn new(base: &'a dyn HostBackend) -> Self {
        Self { base, puts: BTreeMap::new(), dels: BTreeSet::new(), warps: Vec::new() }
    }

    pub fn kv_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AbiError> {
        if self.dels.contains(key) {
            return Ok(None);
        }
        if let Some(v) = self.puts.get(key) {
            return Ok(Some(v.clone()));
        }
        self.base.kv_get(key)
    }

    pub fn kv_put(&mut self, key: &[u8], val: &[u8]) {
        self.dels.remove(key);
        self.puts.insert(key.to_vec(), val.to_vec());
    }

    pub fn kv_del(&mut self, key: &[u8]) {
        self.puts.remove(key);
        self.dels.insert(key.to_vec());
    }

    pub fn emit_warp(&mut self, payload: &[u8]) {
        self.warps.push(payload.to_vec());
    }

    pub fn verify_mldsa65(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.base.verify_mldsa65(pk, msg, sig)
    }

    pub fn commit(self) -> Result<(), AbiError> {
        for k in &self.dels {
            self.base.kv_del(k)?;
        }
        for (k, v) in &self.puts {
            self.base.kv_put(k, v)?;
        }
        for w in &self.warps {
            self.base.emit_warp(w)?;
        }
        Ok(())
    }
}

// ── Exact C99 FFI definitions (hanzo_vm_abi_v1.h) ─────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HanzoVmBufV1 {
    pub ptr: *const u8,
    pub len: u32,
}

#[repr(C)]
pub struct HanzoVmHostV1 {
    pub abi_version: u32,
    pub ctx: *mut c_void,
    pub kv_get: extern "C" fn(*mut c_void, HanzoVmBufV1, *mut HanzoVmBufV1) -> i32,
    pub kv_put: extern "C" fn(*mut c_void, HanzoVmBufV1, HanzoVmBufV1) -> i32,
    pub kv_del: extern "C" fn(*mut c_void, HanzoVmBufV1) -> i32,
    pub emit_warp: extern "C" fn(*mut c_void, HanzoVmBufV1) -> i32,
    pub free_host_buf: extern "C" fn(*mut c_void, HanzoVmBufV1),
}

#[repr(C)]
pub struct HanzoVmVtableV1 {
    pub magic: u32,
    pub abi_version: u32,
    pub call:
        extern "C" fn(*mut c_void, *const HanzoVmHostV1, HanzoVmBufV1, *mut HanzoVmBufV1) -> i32,
    pub free_buf: extern "C" fn(*mut c_void, HanzoVmBufV1),
    pub destroy: extern "C" fn(*mut c_void),
}

pub type HanzoVmAbiV1EntryFn = extern "C" fn(
    *const HanzoVmHostV1,
    HanzoVmBufV1,
    *mut *mut c_void,
    *mut *const HanzoVmVtableV1,
) -> i32;

struct HostBox {
    backend: Box<dyn HostBackend>,
}

unsafe fn slice_from_buf<'a>(b: HanzoVmBufV1) -> &'a [u8] {
    if b.ptr.is_null() || b.len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(b.ptr, b.len as usize)
    }
}

extern "C" fn rust_host_kv_get(ctx: *mut c_void, key: HanzoVmBufV1, out: *mut HanzoVmBufV1) -> i32 {
    std::panic::catch_unwind(|| unsafe {
        if ctx.is_null() || out.is_null() {
            return Status::ErrBadFrame as i32;
        }
        (*out).ptr = ptr::null();
        (*out).len = 0;
        let hb = &*(ctx as *const HostBox);
        let k = slice_from_buf(key);
        match hb.backend.kv_get(k) {
            Ok(Some(v)) => {
                if !v.is_empty() {
                    let mem = libc::malloc(v.len()) as *mut u8;
                    if mem.is_null() {
                        return Status::ErrBadFrame as i32;
                    }
                    ptr::copy_nonoverlapping(v.as_ptr(), mem, v.len());
                    (*out).ptr = mem;
                    (*out).len = v.len() as u32;
                }
                Status::Ok as i32
            }
            Ok(None) => Status::Ok as i32,
            Err(e) => e.status as i32,
        }
    })
    .unwrap_or(Status::ErrBadFrame as i32)
}

extern "C" fn rust_host_kv_put(ctx: *mut c_void, key: HanzoVmBufV1, val: HanzoVmBufV1) -> i32 {
    std::panic::catch_unwind(|| unsafe {
        if ctx.is_null() {
            return Status::ErrBadFrame as i32;
        }
        let hb = &*(ctx as *const HostBox);
        match hb.backend.kv_put(slice_from_buf(key), slice_from_buf(val)) {
            Ok(()) => Status::Ok as i32,
            Err(e) => e.status as i32,
        }
    })
    .unwrap_or(Status::ErrBadFrame as i32)
}

extern "C" fn rust_host_kv_del(ctx: *mut c_void, key: HanzoVmBufV1) -> i32 {
    std::panic::catch_unwind(|| unsafe {
        if ctx.is_null() {
            return Status::ErrBadFrame as i32;
        }
        let hb = &*(ctx as *const HostBox);
        match hb.backend.kv_del(slice_from_buf(key)) {
            Ok(()) => Status::Ok as i32,
            Err(e) => e.status as i32,
        }
    })
    .unwrap_or(Status::ErrBadFrame as i32)
}

extern "C" fn rust_host_emit_warp(ctx: *mut c_void, payload: HanzoVmBufV1) -> i32 {
    std::panic::catch_unwind(|| unsafe {
        if ctx.is_null() {
            return Status::ErrBadFrame as i32;
        }
        let hb = &*(ctx as *const HostBox);
        match hb.backend.emit_warp(slice_from_buf(payload)) {
            Ok(()) => Status::Ok as i32,
            Err(e) => e.status as i32,
        }
    })
    .unwrap_or(Status::ErrBadFrame as i32)
}

extern "C" fn rust_host_free_buf(_ctx: *mut c_void, buf: HanzoVmBufV1) {
    if !buf.ptr.is_null() {
        unsafe { libc::free(buf.ptr as *mut c_void) };
    }
}

/// Native in-process shared-library VM loaded via POSIX `dlopen`.
pub struct NativeVm {
    dl_handle: *mut c_void,
    vm_ctx: *mut c_void,
    vtable: *const HanzoVmVtableV1,
    host: Box<HanzoVmHostV1>,
    host_box: *mut HostBox,
}

unsafe impl Send for NativeVm {}

impl NativeVm {
    /// Load a shared library (`.dylib` / `.so`) exporting `hanzo_vm_abi_v1_entry`
    /// and initialize it with `init_envelope` (opcode `Init`).
    pub fn load(
        lib_path: &Path,
        backend: Box<dyn HostBackend>,
        init_envelope: &Envelope,
    ) -> Result<Self, AbiError> {
        let raw_init = init_envelope.encode();
        Envelope::decode(&raw_init)?;

        let path_c = CString::new(lib_path.to_string_lossy().as_bytes())
            .map_err(|_| AbiError::new(Status::ErrBadFrame, "invalid library path"))?;

        let dl_handle = unsafe { libc::dlopen(path_c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if dl_handle.is_null() {
            let msg = unsafe {
                let err = libc::dlerror();
                if err.is_null() {
                    "dlopen failed".to_string()
                } else {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                }
            };
            return Err(AbiError::new(Status::ErrBadFrame, msg));
        }

        let sym_name = CString::new("hanzo_vm_abi_v1_entry").unwrap();
        let sym = unsafe {
            libc::dlerror();
            libc::dlsym(dl_handle, sym_name.as_ptr())
        };
        if sym.is_null() {
            unsafe { libc::dlclose(dl_handle) };
            return Err(AbiError::new(
                Status::ErrBadFrame,
                "symbol hanzo_vm_abi_v1_entry not found",
            ));
        }

        let entry: HanzoVmAbiV1EntryFn = unsafe { std::mem::transmute(sym) };
        let host_box = Box::into_raw(Box::new(HostBox { backend }));
        let host = Box::new(HanzoVmHostV1 {
            abi_version: ABI_VERSION as u32,
            ctx: host_box as *mut c_void,
            kv_get: rust_host_kv_get,
            kv_put: rust_host_kv_put,
            kv_del: rust_host_kv_del,
            emit_warp: rust_host_emit_warp,
            free_host_buf: rust_host_free_buf,
        });

        let init_buf = HanzoVmBufV1 { ptr: raw_init.as_ptr(), len: raw_init.len() as u32 };
        let mut vm_ctx: *mut c_void = ptr::null_mut();
        let mut vtable: *const HanzoVmVtableV1 = ptr::null();

        let rc = entry(host.as_ref(), init_buf, &mut vm_ctx, &mut vtable);
        if rc != Status::Ok as i32 {
            unsafe {
                drop(Box::from_raw(host_box));
                libc::dlclose(dl_handle);
            }
            return Err(AbiError::new(Status::from_i32(rc), "hanzo_vm_abi_v1_entry failed"));
        }
        if vtable.is_null() {
            unsafe {
                drop(Box::from_raw(host_box));
                libc::dlclose(dl_handle);
            }
            return Err(AbiError::new(Status::ErrInvalidMagic, "null vtable"));
        }
        let vt = unsafe { &*vtable };
        if vt.magic != ABI_MAGIC {
            (vt.destroy)(vm_ctx);
            unsafe {
                drop(Box::from_raw(host_box));
                libc::dlclose(dl_handle);
            }
            return Err(AbiError::new(Status::ErrInvalidMagic, "invalid vtable magic"));
        }
        if vt.abi_version != ABI_VERSION as u32 {
            (vt.destroy)(vm_ctx);
            unsafe {
                drop(Box::from_raw(host_box));
                libc::dlclose(dl_handle);
            }
            return Err(AbiError::new(Status::ErrUnsupportedVer, "unsupported vtable version"));
        }

        Ok(Self { dl_handle, vm_ctx, vtable, host, host_box })
    }

    /// Invoke `vtable->call` with raw `HVM1` envelope bytes.
    pub fn call_raw(&self, raw_req: &[u8]) -> (Vec<u8>, Status) {
        let vt = unsafe { &*self.vtable };
        let req_buf = HanzoVmBufV1 { ptr: raw_req.as_ptr(), len: raw_req.len() as u32 };
        let mut resp_buf = HanzoVmBufV1 { ptr: ptr::null(), len: 0 };
        let rc = (vt.call)(self.vm_ctx, self.host.as_ref(), req_buf, &mut resp_buf);
        let out = if !resp_buf.ptr.is_null() {
            let v = unsafe { slice_from_buf(resp_buf).to_vec() };
            (vt.free_buf)(self.vm_ctx, resp_buf);
            v
        } else {
            Vec::new()
        };
        (out, Status::from_i32(rc))
    }

    /// Encode `req`, call the native VM, and decode the response `Envelope`.
    pub fn call(&self, req: &Envelope) -> Result<Envelope, AbiError> {
        let (raw, st) = self.call_raw(&req.encode());
        if st != Status::Ok {
            return Err(AbiError::new(
                st,
                format!("native vm call op={} failed", req.header.opcode),
            ));
        }
        Envelope::decode(&raw)
    }
}

impl Drop for NativeVm {
    fn drop(&mut self) {
        unsafe {
            if !self.vtable.is_null() && !self.vm_ctx.is_null() {
                ((*self.vtable).destroy)(self.vm_ctx);
                self.vm_ctx = ptr::null_mut();
            }
            if !self.host_box.is_null() {
                drop(Box::from_raw(self.host_box));
                self.host_box = ptr::null_mut();
            }
            if !self.dl_handle.is_null() {
                libc::dlclose(self.dl_handle);
                self.dl_handle = ptr::null_mut();
            }
        }
    }
}
