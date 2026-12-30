// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure Binary ZAP (`0x50–0x5D`) Wire Protocol & Direct Dispatcher for SI @ Home.
//!
//! Zero JSON, zero HTTP, zero `serde_json` on the wire.
//!
//! Wire frame envelope matches `ha::quasar_zap::encode_zap_raw` / `decode_zap_raw` and
//! `hanzo_zap::frame_type` on `hanzod.zap.sock` (stream-framed with `[u32 BE frame_len]`):
//! - `[0..4]`  : `b"ZAP\0"`
//! - `[4..6]`  : `u16 LE = 2` (ZAP wire version 2)
//! - `[6..8]`  : `u16 LE = (op << 8)`
//! - `[8..12]` : `u32 LE = 16` (root offset)
//! - `[12..16]`: `u32 LE = 24 + payload.len()` (total frame size)
//! - `[16..20]`: `u32 LE = if payload.is_empty() { 0 } else { 8 }` (payload relative offset)
//! - `[20..24]`: `u32 LE = payload.len()` (payload byte length)
//! - `[24..]`: pure binary payload (big-endian integers, raw `[u8; 32]` digests,
//!   `u16 BE` length-prefixed UTF-8 strings).

#![deny(warnings)]

use crate::evo_mining::{
    canonical_commitment_digest, AggregationMethod, DEFAULT_MIN_COSINE_TRUST_BPS,
    EVO_EXPERT_DIFFS_ALLOWED, EVO_SUBSPACE_TENSOR_COUNT, MAX_ORTHO_LEAK_PPM,
};
use crate::si_at_home::{
    GpuBackend, GuardAction, HardwareClass, IdleGpuState, ModelTier, WorkClass,
};
use crate::si_at_home_api::{
    DirectGuardStepInput, DirectPromoteInput, DirectReceiptInput, MarketAssetKind, SiAtHomeError,
    SiAtHomeErrorKind, SiAtHomeService, HANZO_L1_CHAIN_ID,
};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Canonical 4-byte ZAP wire magic.
pub const ZAP_MAGIC: &[u8; 4] = b"ZAP\0";
/// ZAP wire version 2.
pub const ZAP_WIRE_VERSION_2: u16 = 2;
/// Fixed ZAP frame header size in bytes.
pub const ZAP_HEADER_SIZE: usize = 16;
/// Fixed root payload descriptor slot size (`[u32 LE rel_off][u32 LE len]`).
pub const ZAP_ROOT_SLOT_SIZE: usize = 8;
/// Minimum valid binary ZAP frame size (`16 + 8 = 24` bytes).
pub const ZAP_MIN_FRAME_SIZE: usize = ZAP_HEADER_SIZE + ZAP_ROOT_SLOT_SIZE;
/// Maximum allowed stream frame size (64 MiB, matching `hanzo_zap::MAX_FRAME`).
pub const ZAP_MAX_FRAME_SIZE: u32 = 64 << 20;

// ---- SI @ Home Pure Binary ZAP Opcodes (0x50..=0x5D) ------------------------

pub const ZAP_OP_SI_STATUS: u16 = 0x50;
pub const ZAP_OP_SI_STATUS_RESP: u16 = 0x51;
pub const ZAP_OP_SI_BIND: u16 = 0x52;
pub const ZAP_OP_SI_BIND_RESP: u16 = 0x53;
pub const ZAP_OP_SI_GUARD_STEP: u16 = 0x54;
pub const ZAP_OP_SI_GUARD_STEP_RESP: u16 = 0x55;
pub const ZAP_OP_SI_RECEIPT: u16 = 0x56;
pub const ZAP_OP_SI_RECEIPT_RESP: u16 = 0x57;
pub const ZAP_OP_SI_SLASH: u16 = 0x58;
pub const ZAP_OP_SI_SLASH_RESP: u16 = 0x59;
pub const ZAP_OP_SI_PROMOTE: u16 = 0x5A;
pub const ZAP_OP_SI_PROMOTE_RESP: u16 = 0x5B;
pub const OP_EVO_COMMIT_REQ: u16 = 0x5C;
pub const OP_EVO_COMMIT_RESP: u16 = 0x5D;

// ---- Binary Status Codes (u8) -----------------------------------------------

pub const STATUS_OK: u8 = 0;
pub const STATUS_INVALID_INPUT: u8 = 1;
pub const STATUS_SLASHED: u8 = 2;
pub const STATUS_DUPLICATE_REPLAY: u8 = 3;
pub const STATUS_SPOT_CHECK_FAILED: u8 = 4;
pub const STATUS_WALLET_MISMATCH: u8 = 5;
pub const STATUS_ZERO_REWARD: u8 = 6;
pub const STATUS_UNAVAILABLE: u8 = 7;
pub const STATUS_MALFORMED: u8 = 8;

// ---- Bitfield Flags ---------------------------------------------------------

pub const STATUS_FLAG_CAN_MINE: u8 = 1 << 0;
pub const STATUS_FLAG_PREEMPTION_WITHIN_SLA: u8 = 1 << 1;
pub const STATUS_FLAG_SLASHED: u8 = 1 << 2;
pub const STATUS_FLAG_AC_POWER_REQUIRED: u8 = 1 << 3;

pub const GUARD_REQ_FLAG_GAME_FOREGROUND: u8 = 1 << 0;
pub const GUARD_REQ_FLAG_AC_POWER_CONNECTED: u8 = 1 << 1;

pub const GUARD_RESP_FLAG_CAN_MINE: u8 = 1 << 0;
pub const GUARD_RESP_FLAG_PREEMPTION_WITHIN_SLA: u8 = 1 << 1;

// ---- Guard Action Wire Codes (0..=6) ----------------------------------------

pub const GUARD_ACTION_CONTINUE_MINING: u8 = 0;
pub const GUARD_ACTION_PREEMPT_IMMEDIATE: u8 = 1;
pub const GUARD_ACTION_HOLD_PREEMPTED: u8 = 2;
pub const GUARD_ACTION_HOLD_COOLDOWN: u8 = 3;
pub const GUARD_ACTION_HOLD_BATTERY: u8 = 4;
pub const GUARD_ACTION_HOLD_THERMAL: u8 = 5;
pub const GUARD_ACTION_RESUME_MINING: u8 = 6;

// ---- Wire Framing (exact match to quasar_zap::encode_zap_raw) ---------------

/// Return the ZAP opcode (`flags >> 8`) if `raw` begins with a valid 16-byte ZAP header.
#[inline]
pub fn peek_op(raw: &[u8]) -> Option<u16> {
    if raw.len() < ZAP_HEADER_SIZE || &raw[0..4] != ZAP_MAGIC {
        return None;
    }
    Some(u16::from_le_bytes([raw[6], raw[7]]) >> 8)
}

/// True iff `op` is one of the 7 SI @ Home binary request opcodes (`0x50, 0x52, 0x54, 0x56, 0x58, 0x5A, 0x5C`).
#[inline]
pub const fn is_request_op(op: u16) -> bool {
    matches!(
        op,
        ZAP_OP_SI_STATUS
            | ZAP_OP_SI_BIND
            | ZAP_OP_SI_GUARD_STEP
            | ZAP_OP_SI_RECEIPT
            | ZAP_OP_SI_SLASH
            | ZAP_OP_SI_PROMOTE
            | OP_EVO_COMMIT_REQ
    )
}

/// Encode a pure binary ZAP v2 frame matching `quasar_zap::encode_zap_raw` byte-for-byte.
#[inline]
pub fn encode_frame(op: u16, payload: &[u8]) -> Vec<u8> {
    let total = ZAP_MIN_FRAME_SIZE + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(ZAP_MAGIC);
    buf.extend_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    buf.extend_from_slice(&(op << 8).to_le_bytes());
    buf.extend_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    buf.extend_from_slice(&(total as u32).to_le_bytes());
    if payload.is_empty() {
        buf.extend_from_slice(&[0u8; ZAP_ROOT_SLOT_SIZE]);
    } else {
        buf.extend_from_slice(&8u32.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
    }
    buf
}

/// Encode a pure binary ZAP v2 frame in a single allocation by writing the payload directly
/// after the 24-byte envelope header and patching the length fields in place.
#[inline]
fn encode_frame_with(
    op: u16,
    payload_cap: usize,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZAP_MIN_FRAME_SIZE + payload_cap);
    buf.extend_from_slice(ZAP_MAGIC);
    buf.extend_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    buf.extend_from_slice(&(op << 8).to_le_bytes());
    buf.extend_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    buf.extend_from_slice(&[0u8; 12]);
    write_payload(&mut buf);
    let total = buf.len();
    let payload_len = total - ZAP_MIN_FRAME_SIZE;
    buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    if payload_len > 0 {
        buf[16..20].copy_from_slice(&8u32.to_le_bytes());
        buf[20..24].copy_from_slice(&(payload_len as u32).to_le_bytes());
    }
    buf
}

/// Decode a pure binary ZAP frame, returning `(op, payload_slice)` with zero copies.
#[inline]
pub fn decode_frame(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < ZAP_MIN_FRAME_SIZE || &raw[0..4] != ZAP_MAGIC {
        return None;
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != 1 && version != ZAP_WIRE_VERSION_2 {
        return None;
    }
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let root_off = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let total_sz = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if total_sz < ZAP_MIN_FRAME_SIZE
        || total_sz > raw.len()
        || root_off < ZAP_HEADER_SIZE
        || root_off.saturating_add(ZAP_ROOT_SLOT_SIZE) > total_sz
    {
        return None;
    }
    let op = flags >> 8;
    let rel_off = i32::from_le_bytes([
        raw[root_off],
        raw[root_off + 1],
        raw[root_off + 2],
        raw[root_off + 3],
    ]) as i64;
    let len = u32::from_le_bytes([
        raw[root_off + 4],
        raw[root_off + 5],
        raw[root_off + 6],
        raw[root_off + 7],
    ]) as usize;
    if len == 0 {
        return Some((op, &[]));
    }
    let data_pos = (root_off as i64).checked_add(rel_off)?;
    if data_pos < ZAP_HEADER_SIZE as i64 {
        return None;
    }
    let start = data_pos as usize;
    let end = start.checked_add(len)?;
    if end > total_sz {
        return None;
    }
    Some((op, &raw[start..end]))
}

/// Write a length-prefixed (`[u32 BE frame_len][frame]`) pure binary ZAP frame in one coalesced syscall.
pub async fn write_stream_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    let len = u32::try_from(frame.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let prefix = len.to_be_bytes();
    if frame.is_empty() {
        w.write_all(&prefix).await?;
    } else if w.is_write_vectored() {
        let mut head: &[u8] = &prefix;
        let mut tail: &[u8] = frame;
        while !head.is_empty() || !tail.is_empty() {
            let bufs = [io::IoSlice::new(head), io::IoSlice::new(tail)];
            let slices: &[io::IoSlice<'_>] = if head.is_empty() {
                &bufs[1..2]
            } else if tail.is_empty() {
                &bufs[0..1]
            } else {
                &bufs[..]
            };
            let n = w.write_vectored(slices).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "si_at_home_zap: short write",
                ));
            }
            if n < head.len() {
                head = &head[n..];
            } else {
                let rem = n - head.len();
                head = &[];
                tail = &tail[rem..];
            }
        }
    } else if 4 + frame.len() <= 4096 {
        let mut stack = [0u8; 4096];
        stack[..4].copy_from_slice(&prefix);
        stack[4..4 + frame.len()].copy_from_slice(frame);
        w.write_all(&stack[..4 + frame.len()]).await?;
    } else {
        let mut buf = Vec::with_capacity(4 + frame.len());
        buf.extend_from_slice(&prefix);
        buf.extend_from_slice(frame);
        w.write_all(&buf).await?;
    }
    w.flush().await
}

/// Read a length-prefixed (`[u32 BE frame_len][frame]`) pure binary ZAP frame from an async stream.
pub async fn read_stream_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    match r.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(prefix);
    if n < ZAP_MIN_FRAME_SIZE as u32 || n > ZAP_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid ZAP binary frame length: {n}"),
        ));
    }
    let mut buf = vec![0u8; n as usize];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

// ---- Enum Byte Code Mappings ------------------------------------------------

pub const fn hardware_class_to_wire(v: HardwareClass) -> u8 {
    match v {
        HardwareClass::Bc250Ps5Apu => 0,
        HardwareClass::XboxSeriesXDevMode => 1,
        HardwareClass::XboxSeriesSDevMode => 2,
        HardwareClass::RogXboxAllyX => 3,
        HardwareClass::GamingPcDiscrete => 4,
        HardwareClass::AppleSiliconUnified => 5,
        HardwareClass::GenericLinux => 6,
    }
}

pub const fn hardware_class_from_wire(code: u8) -> Option<HardwareClass> {
    match code {
        0 => Some(HardwareClass::Bc250Ps5Apu),
        1 => Some(HardwareClass::XboxSeriesXDevMode),
        2 => Some(HardwareClass::XboxSeriesSDevMode),
        3 => Some(HardwareClass::RogXboxAllyX),
        4 => Some(HardwareClass::GamingPcDiscrete),
        5 => Some(HardwareClass::AppleSiliconUnified),
        6 => Some(HardwareClass::GenericLinux),
        _ => None,
    }
}

pub const fn gpu_backend_to_wire(v: GpuBackend) -> u8 {
    match v {
        GpuBackend::Vulkan => 0,
        GpuBackend::WgpuDx12 => 1,
        GpuBackend::Metal => 2,
        GpuBackend::Cuda => 3,
        GpuBackend::Rocm => 4,
        GpuBackend::Cpu => 5,
    }
}

pub const fn gpu_backend_from_wire(code: u8) -> Option<GpuBackend> {
    match code {
        0 => Some(GpuBackend::Vulkan),
        1 => Some(GpuBackend::WgpuDx12),
        2 => Some(GpuBackend::Metal),
        3 => Some(GpuBackend::Cuda),
        4 => Some(GpuBackend::Rocm),
        5 => Some(GpuBackend::Cpu),
        _ => None,
    }
}

pub const fn model_tier_to_wire(v: ModelTier) -> u8 {
    match v {
        ModelTier::Zen7Nano => 0,
        ModelTier::Zen7Mini => 1,
        ModelTier::Zen7_35bA3b => 2,
        ModelTier::Zen8 => 3,
    }
}

pub const fn model_tier_from_wire(code: u8) -> Option<ModelTier> {
    match code {
        0 => Some(ModelTier::Zen7Nano),
        1 => Some(ModelTier::Zen7Mini),
        2 => Some(ModelTier::Zen7_35bA3b),
        3 => Some(ModelTier::Zen8),
        _ => None,
    }
}

pub const fn idle_gpu_state_to_wire(v: IdleGpuState) -> u8 {
    match v {
        IdleGpuState::IdleMining => 0,
        IdleGpuState::EvictingForGame => 1,
        IdleGpuState::PausedForGame => 2,
        IdleGpuState::Cooldown => 3,
        IdleGpuState::PausedForBattery => 4,
        IdleGpuState::ThermalThrottled => 5,
    }
}

pub const fn idle_gpu_state_from_wire(code: u8) -> Option<IdleGpuState> {
    match code {
        0 => Some(IdleGpuState::IdleMining),
        1 => Some(IdleGpuState::EvictingForGame),
        2 => Some(IdleGpuState::PausedForGame),
        3 => Some(IdleGpuState::Cooldown),
        4 => Some(IdleGpuState::PausedForBattery),
        5 => Some(IdleGpuState::ThermalThrottled),
        _ => None,
    }
}

pub const fn guard_action_to_wire(action: GuardAction, _resumed_from_non_mining: bool) -> u8 {
    match action {
        GuardAction::AllowMining => GUARD_ACTION_CONTINUE_MINING,
        GuardAction::EvictImmediately => GUARD_ACTION_PREEMPT_IMMEDIATE,
        GuardAction::HoldPaused => GUARD_ACTION_HOLD_PREEMPTED,
        GuardAction::WaitCooldown => GUARD_ACTION_HOLD_COOLDOWN,
        GuardAction::PauseBattery => GUARD_ACTION_HOLD_BATTERY,
        GuardAction::ThrottleThermal => GUARD_ACTION_HOLD_THERMAL,
    }
}

pub const fn guard_action_from_wire(code: u8) -> Option<GuardAction> {
    match code {
        GUARD_ACTION_CONTINUE_MINING | GUARD_ACTION_RESUME_MINING => Some(GuardAction::AllowMining),
        GUARD_ACTION_PREEMPT_IMMEDIATE => Some(GuardAction::EvictImmediately),
        GUARD_ACTION_HOLD_PREEMPTED => Some(GuardAction::HoldPaused),
        GUARD_ACTION_HOLD_COOLDOWN => Some(GuardAction::WaitCooldown),
        GUARD_ACTION_HOLD_BATTERY => Some(GuardAction::PauseBattery),
        GUARD_ACTION_HOLD_THERMAL => Some(GuardAction::ThrottleThermal),
        _ => None,
    }
}

pub const fn work_class_to_wire(v: WorkClass) -> u8 {
    match v {
        WorkClass::OpenInference => 0,
        WorkClass::RlvrRolloutVerify => 1,
        WorkClass::BlindEval => 2,
        WorkClass::NullspaceDeltaStep => 3,
    }
}

pub const fn work_class_from_wire(code: u8) -> Option<WorkClass> {
    match code {
        0 => Some(WorkClass::OpenInference),
        1 => Some(WorkClass::RlvrRolloutVerify),
        2 => Some(WorkClass::BlindEval),
        3 => Some(WorkClass::NullspaceDeltaStep),
        _ => None,
    }
}

pub const fn error_kind_to_status(kind: SiAtHomeErrorKind) -> u8 {
    match kind {
        SiAtHomeErrorKind::InvalidInput => STATUS_INVALID_INPUT,
        SiAtHomeErrorKind::Slashed => STATUS_SLASHED,
        SiAtHomeErrorKind::DuplicateReplay => STATUS_DUPLICATE_REPLAY,
        SiAtHomeErrorKind::SpotCheckFailed => STATUS_SPOT_CHECK_FAILED,
        SiAtHomeErrorKind::WalletMismatch => STATUS_WALLET_MISMATCH,
        SiAtHomeErrorKind::ZeroReward => STATUS_ZERO_REWARD,
        SiAtHomeErrorKind::Unavailable => STATUS_UNAVAILABLE,
    }
}

// ---- Binary Cursor / Writer Primitives (Zero Allocations on Read) -----------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    #[inline]
    fn read_u16_be(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    #[inline]
    fn read_u32_be(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u64_be(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_be_bytes(b.try_into().ok()?))
    }

    #[inline]
    fn read_u128_be(&mut self) -> Option<u128> {
        let b = self.take(16)?;
        Some(u128::from_be_bytes(b.try_into().ok()?))
    }

    #[inline]
    fn read_bytes32(&mut self) -> Option<[u8; 32]> {
        let b = self.take(32)?;
        b.try_into().ok()
    }

    #[inline]
    fn read_str(&mut self) -> Option<String> {
        let len = usize::from(self.read_u16_be()?);
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }

    #[inline]
    const fn is_exhausted(&self) -> bool {
        self.pos == self.buf.len()
    }
}

#[inline]
fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let clamped_len = if bytes.len() <= usize::from(u16::MAX) {
        bytes.len()
    } else {
        let mut idx = usize::from(u16::MAX);
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        idx
    };
    out.extend_from_slice(&(clamped_len as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..clamped_len]);
}

// ---- Wire Payload Structs (0x50..=0x5B) -------------------------------------

/// `0x50` Request payload (empty).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiStatusRequest;

impl SiStatusRequest {
    pub fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        payload.is_empty().then_some(Self)
    }

    pub fn to_frame(self) -> Vec<u8> {
        encode_frame(ZAP_OP_SI_STATUS, &[])
    }
}

/// `0x51` Response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiStatusResponse {
    pub status: u8,
    pub chain_id: u32,
    pub hw_class: u8,
    pub gpu_backend: u8,
    pub model_tier: u8,
    pub guard_state: u8,
    pub flags: u8,
    pub max_temp_c: u8,
    pub effective_memory_mib: u64,
    pub last_preemption_ms: Option<u64>,
    pub total_receipts: u64,
    pub total_micro_units: u64,
    pub pending_settlements: u32,
    pub open_inf_micro: u64,
    pub rlvr_micro: u64,
    pub blind_eval_micro: u64,
    pub nullspace_micro: u64,
    pub node_id: String,
    pub bound_wallet: String,
    pub relay_endpoint: String,
}

impl SiStatusResponse {
    pub fn error(status: u8) -> Self {
        Self {
            status,
            chain_id: 0,
            hw_class: 0,
            gpu_backend: 0,
            model_tier: 0,
            guard_state: 0,
            flags: 0,
            max_temp_c: 0,
            effective_memory_mib: 0,
            last_preemption_ms: None,
            total_receipts: 0,
            total_micro_units: 0,
            pending_settlements: 0,
            open_inf_micro: 0,
            rlvr_micro: 0,
            blind_eval_micro: 0,
            nullspace_micro: 0,
            node_id: String::new(),
            bound_wallet: String::new(),
            relay_endpoint: String::new(),
        }
    }

    pub const fn can_mine(&self) -> bool {
        (self.flags & STATUS_FLAG_CAN_MINE) != 0
    }

    pub const fn preemption_within_sla(&self) -> bool {
        (self.flags & STATUS_FLAG_PREEMPTION_WITHIN_SLA) != 0
    }

    pub const fn slashed(&self) -> bool {
        (self.flags & STATUS_FLAG_SLASHED) != 0
    }

    pub const fn ac_power_required(&self) -> bool {
        (self.flags & STATUS_FLAG_AC_POWER_REQUIRED) != 0
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.push(self.hw_class);
        out.push(self.gpu_backend);
        out.push(self.model_tier);
        out.push(self.guard_state);
        out.push(self.flags);
        out.push(self.max_temp_c);
        out.extend_from_slice(&self.effective_memory_mib.to_be_bytes());
        out.extend_from_slice(&self.last_preemption_ms.unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(&self.total_receipts.to_be_bytes());
        out.extend_from_slice(&self.total_micro_units.to_be_bytes());
        out.extend_from_slice(&self.pending_settlements.to_be_bytes());
        out.extend_from_slice(&self.open_inf_micro.to_be_bytes());
        out.extend_from_slice(&self.rlvr_micro.to_be_bytes());
        out.extend_from_slice(&self.blind_eval_micro.to_be_bytes());
        out.extend_from_slice(&self.nullspace_micro.to_be_bytes());
        push_str(out, &self.node_id);
        push_str(out, &self.bound_wallet);
        push_str(out, &self.relay_endpoint);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            85 + self.node_id.len() + self.bound_wallet.len() + self.relay_endpoint.len(),
        );
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let chain_id = r.read_u32_be()?;
        let hw_class = r.read_u8()?;
        let gpu_backend = r.read_u8()?;
        let model_tier = r.read_u8()?;
        let guard_state = r.read_u8()?;
        let flags = r.read_u8()?;
        let max_temp_c = r.read_u8()?;
        let effective_memory_mib = r.read_u64_be()?;
        let raw_preemption = r.read_u64_be()?;
        let last_preemption_ms = (raw_preemption != u64::MAX).then_some(raw_preemption);
        let total_receipts = r.read_u64_be()?;
        let total_micro_units = r.read_u64_be()?;
        let pending_settlements = r.read_u32_be()?;
        let open_inf_micro = r.read_u64_be()?;
        let rlvr_micro = r.read_u64_be()?;
        let blind_eval_micro = r.read_u64_be()?;
        let nullspace_micro = r.read_u64_be()?;
        let node_id = r.read_str()?;
        let bound_wallet = r.read_str()?;
        let relay_endpoint = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            chain_id,
            hw_class,
            gpu_backend,
            model_tier,
            guard_state,
            flags,
            max_temp_c,
            effective_memory_mib,
            last_preemption_ms,
            total_receipts,
            total_micro_units,
            pending_settlements,
            open_inf_micro,
            rlvr_micro,
            blind_eval_micro,
            nullspace_micro,
            node_id,
            bound_wallet,
            relay_endpoint,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            ZAP_OP_SI_STATUS_RESP,
            85 + self.node_id.len() + self.bound_wallet.len() + self.relay_endpoint.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x52` Request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiBindRequest {
    pub node_id: String,
    pub wallet_address: String,
}

impl SiBindRequest {
    fn encode_into(&self, out: &mut Vec<u8>) {
        push_str(out, &self.node_id);
        push_str(out, &self.wallet_address);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.node_id.len() + self.wallet_address.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let node_id = r.read_str()?;
        let wallet_address = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            node_id,
            wallet_address,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            ZAP_OP_SI_BIND,
            4 + self.node_id.len() + self.wallet_address.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x53` Response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiBindResponse {
    pub status: u8,
    pub chain_id: u32,
    pub qr_uri: String,
    pub err_msg: String,
}

impl SiBindResponse {
    pub fn error(status: u8, err_msg: impl Into<String>) -> Self {
        Self {
            status,
            chain_id: 0,
            qr_uri: String::new(),
            err_msg: err_msg.into(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        push_str(out, &self.qr_uri);
        push_str(out, &self.err_msg);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.qr_uri.len() + self.err_msg.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let chain_id = r.read_u32_be()?;
        let qr_uri = r.read_str()?;
        let err_msg = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            chain_id,
            qr_uri,
            err_msg,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            ZAP_OP_SI_BIND_RESP,
            9 + self.qr_uri.len() + self.err_msg.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x54` Request payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiGuardStepRequest {
    pub game_foreground: bool,
    pub ac_power_connected: bool,
    pub gpu_temp_c: u8,
    pub now_ms: u64,
    pub preemption_elapsed_ms: Option<u64>,
}

impl SiGuardStepRequest {
    fn encode_into(&self, out: &mut Vec<u8>) {
        let mut flags = 0u8;
        if self.game_foreground {
            flags |= GUARD_REQ_FLAG_GAME_FOREGROUND;
        }
        if self.ac_power_connected {
            flags |= GUARD_REQ_FLAG_AC_POWER_CONNECTED;
        }
        out.push(flags);
        out.push(self.gpu_temp_c);
        out.extend_from_slice(&self.now_ms.to_be_bytes());
        out.extend_from_slice(&self.preemption_elapsed_ms.unwrap_or(u64::MAX).to_be_bytes());
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let flags = r.read_u8()?;
        let gpu_temp_c = r.read_u8()?;
        let now_ms = r.read_u64_be()?;
        let raw_elapsed = r.read_u64_be()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            game_foreground: (flags & GUARD_REQ_FLAG_GAME_FOREGROUND) != 0,
            ac_power_connected: (flags & GUARD_REQ_FLAG_AC_POWER_CONNECTED) != 0,
            gpu_temp_c,
            now_ms,
            preemption_elapsed_ms: (raw_elapsed != u64::MAX).then_some(raw_elapsed),
        })
    }

    pub fn to_frame(self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_GUARD_STEP, 18, |out| self.encode_into(out))
    }
}

/// `0x55` Response payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiGuardStepResponse {
    pub status: u8,
    pub action: u8,
    pub guard_state: u8,
    pub flags: u8,
    pub last_preemption_ms: Option<u64>,
}

impl SiGuardStepResponse {
    pub const fn error(status: u8) -> Self {
        Self {
            status,
            action: 0,
            guard_state: 0,
            flags: 0,
            last_preemption_ms: None,
        }
    }

    pub const fn can_mine(&self) -> bool {
        (self.flags & GUARD_RESP_FLAG_CAN_MINE) != 0
    }

    pub const fn preemption_within_sla(&self) -> bool {
        (self.flags & GUARD_RESP_FLAG_PREEMPTION_WITHIN_SLA) != 0
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.push(self.action);
        out.push(self.guard_state);
        out.push(self.flags);
        out.extend_from_slice(&self.last_preemption_ms.unwrap_or(u64::MAX).to_be_bytes());
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let action = r.read_u8()?;
        let guard_state = r.read_u8()?;
        let flags = r.read_u8()?;
        let raw_preemption = r.read_u64_be()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            action,
            guard_state,
            flags,
            last_preemption_ms: (raw_preemption != u64::MAX).then_some(raw_preemption),
        })
    }

    pub fn to_frame(self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_GUARD_STEP_RESP, 12, |out| self.encode_into(out))
    }
}

/// `0x56` Request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiReceiptRequest {
    pub work_class: u8,
    pub spot_check_passed: bool,
    pub verified_tokens: u64,
    pub verified_rollouts_passed: u32,
    pub model_sha256: [u8; 32],
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub spot_check_seed: [u8; 32],
    pub pq_attestation_hash: [u8; 32],
    pub expected_digest: [u8; 32],
    pub node_id: String,
    pub wallet_address: String,
}

impl SiReceiptRequest {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.work_class);
        out.push(u8::from(self.spot_check_passed));
        out.extend_from_slice(&self.verified_tokens.to_be_bytes());
        out.extend_from_slice(&self.verified_rollouts_passed.to_be_bytes());
        out.extend_from_slice(&self.model_sha256);
        out.extend_from_slice(&self.input_digest);
        out.extend_from_slice(&self.output_digest);
        out.extend_from_slice(&self.spot_check_seed);
        out.extend_from_slice(&self.pq_attestation_hash);
        out.extend_from_slice(&self.expected_digest);
        push_str(out, &self.node_id);
        push_str(out, &self.wallet_address);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(210 + self.node_id.len() + self.wallet_address.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let work_class = r.read_u8()?;
        let spot_raw = r.read_u8()?;
        if spot_raw > 1 {
            return None;
        }
        let verified_tokens = r.read_u64_be()?;
        let verified_rollouts_passed = r.read_u32_be()?;
        let model_sha256 = r.read_bytes32()?;
        let input_digest = r.read_bytes32()?;
        let output_digest = r.read_bytes32()?;
        let spot_check_seed = r.read_bytes32()?;
        let pq_attestation_hash = r.read_bytes32()?;
        let expected_digest = r.read_bytes32()?;
        let node_id = r.read_str()?;
        let wallet_address = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            work_class,
            spot_check_passed: spot_raw == 1,
            verified_tokens,
            verified_rollouts_passed,
            model_sha256,
            input_digest,
            output_digest,
            spot_check_seed,
            pq_attestation_hash,
            expected_digest,
            node_id,
            wallet_address,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            ZAP_OP_SI_RECEIPT,
            210 + self.node_id.len() + self.wallet_address.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x57` Response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiReceiptResponse {
    pub status: u8,
    pub receipt_digest: [u8; 32],
    pub reward_micro_units: u64,
    pub reward_wei: u128,
    pub err_msg: String,
}

impl SiReceiptResponse {
    pub fn error(status: u8, err_msg: impl Into<String>) -> Self {
        Self {
            status,
            receipt_digest: [0u8; 32],
            reward_micro_units: 0,
            reward_wei: 0,
            err_msg: err_msg.into(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.extend_from_slice(&self.receipt_digest);
        out.extend_from_slice(&self.reward_micro_units.to_be_bytes());
        out.extend_from_slice(&self.reward_wei.to_be_bytes());
        push_str(out, &self.err_msg);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(59 + self.err_msg.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let receipt_digest = r.read_bytes32()?;
        let reward_micro_units = r.read_u64_be()?;
        let reward_wei = r.read_u128_be()?;
        let err_msg = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            receipt_digest,
            reward_micro_units,
            reward_wei,
            err_msg,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_RECEIPT_RESP, 59 + self.err_msg.len(), |out| {
            self.encode_into(out)
        })
    }
}

/// `0x58` Request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiSlashRequest {
    pub reason_hash: [u8; 32],
    pub node_id: String,
}

impl SiSlashRequest {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.reason_hash);
        push_str(out, &self.node_id);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34 + self.node_id.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let reason_hash = r.read_bytes32()?;
        let node_id = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            reason_hash,
            node_id,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_SLASH, 34 + self.node_id.len(), |out| {
            self.encode_into(out)
        })
    }
}

/// `0x59` Response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiSlashResponse {
    pub status: u8,
    pub reason_hash: [u8; 32],
    pub err_msg: String,
}

impl SiSlashResponse {
    pub fn error(status: u8, err_msg: impl Into<String>) -> Self {
        Self {
            status,
            reason_hash: [0u8; 32],
            err_msg: err_msg.into(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.extend_from_slice(&self.reason_hash);
        push_str(out, &self.err_msg);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(35 + self.err_msg.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let reason_hash = r.read_bytes32()?;
        let err_msg = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            reason_hash,
            err_msg,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_SLASH_RESP, 35 + self.err_msg.len(), |out| {
            self.encode_into(out)
        })
    }
}

/// `0x5A` Request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiPromoteRequest {
    pub asset_kind: u8,
    pub content_sha256: [u8; 32],
    pub parent_sha256: [u8; 32],
    pub base_expert_bank_sha256: [u8; 32],
    pub max_overlay_bytes: u64,
    pub rollback_on_canary_fail: bool,
    pub sku_id: String,
    pub namespace: String,
}

impl SiPromoteRequest {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.asset_kind);
        out.extend_from_slice(&self.content_sha256);
        out.extend_from_slice(&self.parent_sha256);
        out.extend_from_slice(&self.base_expert_bank_sha256);
        out.extend_from_slice(&self.max_overlay_bytes.to_be_bytes());
        out.push(u8::from(self.rollback_on_canary_fail));
        push_str(out, &self.sku_id);
        push_str(out, &self.namespace);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(110 + self.sku_id.len() + self.namespace.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let asset_kind = r.read_u8()?;
        let content_sha256 = r.read_bytes32()?;
        let parent_sha256 = r.read_bytes32()?;
        let base_expert_bank_sha256 = r.read_bytes32()?;
        let max_overlay_bytes = r.read_u64_be()?;
        let rollback_raw = r.read_u8()?;
        if rollback_raw > 1 {
            return None;
        }
        let sku_id = r.read_str()?;
        let namespace = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            asset_kind,
            content_sha256,
            parent_sha256,
            base_expert_bank_sha256,
            max_overlay_bytes,
            rollback_on_canary_fail: rollback_raw == 1,
            sku_id,
            namespace,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            ZAP_OP_SI_PROMOTE,
            110 + self.sku_id.len() + self.namespace.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x5B` Response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiPromoteResponse {
    pub status: u8,
    pub manifest_digest: [u8; 32],
    pub overlay_digest: [u8; 32],
    pub err_msg: String,
}

impl SiPromoteResponse {
    pub fn error(status: u8, err_msg: impl Into<String>) -> Self {
        Self {
            status,
            manifest_digest: [0u8; 32],
            overlay_digest: [0u8; 32],
            err_msg: err_msg.into(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.status);
        out.extend_from_slice(&self.manifest_digest);
        out.extend_from_slice(&self.overlay_digest);
        push_str(out, &self.err_msg);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(67 + self.err_msg.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let manifest_digest = r.read_bytes32()?;
        let overlay_digest = r.read_bytes32()?;
        let err_msg = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            manifest_digest,
            overlay_digest,
            err_msg,
        })
    }

    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(ZAP_OP_SI_PROMOTE_RESP, 67 + self.err_msg.len(), |out| {
            self.encode_into(out)
        })
    }
}

/// `0x5C` (`OP_EVO_COMMIT_REQ`) Pure binary uniform-subspace delta commitment request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvoCommitRequest {
    pub parent_epoch_id: u64,
    pub tensor_count: u16,
    pub expert_diff_count: u32,
    pub ortho_leak_ppm: u32,
    pub cosine_trust_bps: i16,
    pub aggregation_method: u8,
    pub verified_tokens: u64,
    pub verified_rollouts_passed: u32,
    pub base_backbone_sha256: [u8; 32],
    pub parent_delta_sha256: [u8; 32],
    pub delta_sha256: [u8; 32],
    pub verifier_receipt_hash: [u8; 32],
    pub pq_attestation_hash: [u8; 32],
    pub node_id: String,
    pub wallet_address: String,
}

impl EvoCommitRequest {
    #[inline]
    fn encode_into(&self, out: &mut Vec<u8>) {
        let mut fixed = [0u8; 193];
        fixed[0..8].copy_from_slice(&self.parent_epoch_id.to_be_bytes());
        fixed[8..10].copy_from_slice(&self.tensor_count.to_be_bytes());
        fixed[10..14].copy_from_slice(&self.expert_diff_count.to_be_bytes());
        fixed[14..18].copy_from_slice(&self.ortho_leak_ppm.to_be_bytes());
        fixed[18..20].copy_from_slice(&self.cosine_trust_bps.to_be_bytes());
        fixed[20] = self.aggregation_method;
        fixed[21..29].copy_from_slice(&self.verified_tokens.to_be_bytes());
        fixed[29..33].copy_from_slice(&self.verified_rollouts_passed.to_be_bytes());
        fixed[33..65].copy_from_slice(&self.base_backbone_sha256);
        fixed[65..97].copy_from_slice(&self.parent_delta_sha256);
        fixed[97..129].copy_from_slice(&self.delta_sha256);
        fixed[129..161].copy_from_slice(&self.verifier_receipt_hash);
        fixed[161..193].copy_from_slice(&self.pq_attestation_hash);
        out.extend_from_slice(&fixed);
        push_str(out, &self.node_id);
        push_str(out, &self.wallet_address);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(197 + self.node_id.len() + self.wallet_address.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < 197 {
            return None;
        }
        let parent_epoch_id = u64::from_be_bytes(payload[0..8].try_into().ok()?);
        let tensor_count = u16::from_be_bytes([payload[8], payload[9]]);
        let expert_diff_count =
            u32::from_be_bytes([payload[10], payload[11], payload[12], payload[13]]);
        let ortho_leak_ppm =
            u32::from_be_bytes([payload[14], payload[15], payload[16], payload[17]]);
        let cosine_trust_bps = i16::from_be_bytes([payload[18], payload[19]]);
        let aggregation_method = payload[20];
        let verified_tokens = u64::from_be_bytes(payload[21..29].try_into().ok()?);
        let verified_rollouts_passed =
            u32::from_be_bytes([payload[29], payload[30], payload[31], payload[32]]);
        let base_backbone_sha256: [u8; 32] = payload[33..65].try_into().ok()?;
        let parent_delta_sha256: [u8; 32] = payload[65..97].try_into().ok()?;
        let delta_sha256: [u8; 32] = payload[97..129].try_into().ok()?;
        let verifier_receipt_hash: [u8; 32] = payload[129..161].try_into().ok()?;
        let pq_attestation_hash: [u8; 32] = payload[161..193].try_into().ok()?;
        let mut r = Reader::new(&payload[193..]);
        let node_id = r.read_str()?;
        let wallet_address = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            parent_epoch_id,
            tensor_count,
            expert_diff_count,
            ortho_leak_ppm,
            cosine_trust_bps,
            aggregation_method,
            verified_tokens,
            verified_rollouts_passed,
            base_backbone_sha256,
            parent_delta_sha256,
            delta_sha256,
            verifier_receipt_hash,
            pq_attestation_hash,
            node_id,
            wallet_address,
        })
    }

    #[inline]
    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(
            OP_EVO_COMMIT_REQ,
            197 + self.node_id.len() + self.wallet_address.len(),
            |out| self.encode_into(out),
        )
    }
}

/// `0x5D` (`OP_EVO_COMMIT_RESP`) Pure binary uniform-subspace delta commitment response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvoCommitResponse {
    pub status: u8,
    pub accepted: bool,
    pub contribution_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub reward_micro_units: u64,
    pub reject_reason: String,
}

impl EvoCommitResponse {
    pub fn error(status: u8, reject_reason: impl Into<String>) -> Self {
        Self {
            status,
            accepted: false,
            contribution_digest: [0u8; 32],
            receipt_digest: [0u8; 32],
            reward_micro_units: 0,
            reject_reason: reject_reason.into(),
        }
    }

    pub fn rejected(
        status: u8,
        contribution_digest: [u8; 32],
        reject_reason: impl Into<String>,
    ) -> Self {
        Self {
            status,
            accepted: false,
            contribution_digest,
            receipt_digest: [0u8; 32],
            reward_micro_units: 0,
            reject_reason: reject_reason.into(),
        }
    }

    #[inline]
    fn encode_into(&self, out: &mut Vec<u8>) {
        let mut fixed = [0u8; 74];
        fixed[0] = self.status;
        fixed[1] = u8::from(self.accepted);
        fixed[2..34].copy_from_slice(&self.contribution_digest);
        fixed[34..66].copy_from_slice(&self.receipt_digest);
        fixed[66..74].copy_from_slice(&self.reward_micro_units.to_be_bytes());
        out.extend_from_slice(&fixed);
        push_str(out, &self.reject_reason);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(76 + self.reject_reason.len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < 76 {
            return None;
        }
        let status = payload[0];
        let accepted_raw = payload[1];
        if accepted_raw > 1 {
            return None;
        }
        let contribution_digest: [u8; 32] = payload[2..34].try_into().ok()?;
        let receipt_digest: [u8; 32] = payload[34..66].try_into().ok()?;
        let reward_micro_units = u64::from_be_bytes(payload[66..74].try_into().ok()?);
        let mut r = Reader::new(&payload[74..]);
        let reject_reason = r.read_str()?;
        if !r.is_exhausted() {
            return None;
        }
        Some(Self {
            status,
            accepted: accepted_raw == 1,
            contribution_digest,
            receipt_digest,
            reward_micro_units,
            reject_reason,
        })
    }

    #[inline]
    pub fn to_frame(&self) -> Vec<u8> {
        encode_frame_with(OP_EVO_COMMIT_RESP, 76 + self.reject_reason.len(), |out| {
            self.encode_into(out)
        })
    }
}

// ---- Direct Pure Binary Dispatcher (Zero JSON, Zero HTTP) -------------------

fn error_response_for_op(op: u16, status: u8, msg: &str) -> Vec<u8> {
    match op {
        ZAP_OP_SI_STATUS => SiStatusResponse::error(status).to_frame(),
        ZAP_OP_SI_BIND => SiBindResponse::error(status, msg).to_frame(),
        ZAP_OP_SI_GUARD_STEP => SiGuardStepResponse::error(status).to_frame(),
        ZAP_OP_SI_RECEIPT => SiReceiptResponse::error(status, msg).to_frame(),
        ZAP_OP_SI_SLASH => SiSlashResponse::error(status, msg).to_frame(),
        ZAP_OP_SI_PROMOTE => SiPromoteResponse::error(status, msg).to_frame(),
        OP_EVO_COMMIT_REQ => EvoCommitResponse::error(status, msg).to_frame(),
        _ => encode_frame(op.saturating_add(1), &[status]),
    }
}

/// Dispatch a raw binary ZAP frame if its opcode is in `0x50..=0x5C` (even request opcodes).
///
/// Returns `None` if `raw_frame` does not carry an SI @ Home request opcode so the caller
/// can hand it off to another protocol handler. Otherwise returns the complete binary ZAP
/// response frame (`op + 1`) without touching `hanzo_zap`, `http.rs`, or `serde_json`.
pub fn dispatch(svc: Option<&SiAtHomeService>, raw_frame: &[u8]) -> Option<Vec<u8>> {
    let peeked = peek_op(raw_frame)?;
    if !is_request_op(peeked) {
        return None;
    }

    let (op, payload) = match decode_frame(raw_frame) {
        Some(parts) => parts,
        None => {
            return Some(error_response_for_op(
                peeked,
                STATUS_MALFORMED,
                "malformed ZAP binary frame envelope",
            ));
        }
    };

    let Some(svc) = svc else {
        return Some(error_response_for_op(
            op,
            STATUS_UNAVAILABLE,
            "si-at-home service is unavailable",
        ));
    };

    let resp = match op {
        ZAP_OP_SI_STATUS => handle_status(svc, payload),
        ZAP_OP_SI_BIND => handle_bind(svc, payload),
        ZAP_OP_SI_GUARD_STEP => handle_guard_step(svc, payload),
        ZAP_OP_SI_RECEIPT => handle_receipt(svc, payload),
        ZAP_OP_SI_SLASH => handle_slash(svc, payload),
        ZAP_OP_SI_PROMOTE => handle_promote(svc, payload),
        OP_EVO_COMMIT_REQ => handle_evo_commit(svc, payload),
        _ => return None,
    };
    Some(resp)
}

fn handle_status(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    if SiStatusRequest::decode(payload).is_none() {
        return SiStatusResponse::error(STATUS_MALFORMED).to_frame();
    }
    let snap = svc.status_snapshot();
    let mut flags = 0u8;
    if snap.guard.can_mine {
        flags |= STATUS_FLAG_CAN_MINE;
    }
    if snap.guard.preemption_within_sla {
        flags |= STATUS_FLAG_PREEMPTION_WITHIN_SLA;
    }
    if snap.slashed {
        flags |= STATUS_FLAG_SLASHED;
    }
    if snap.profile.ac_power_required {
        flags |= STATUS_FLAG_AC_POWER_REQUIRED;
    }

    SiStatusResponse {
        status: STATUS_OK,
        chain_id: snap.chain_id.min(u64::from(u32::MAX)) as u32,
        hw_class: hardware_class_to_wire(snap.profile.hardware_class),
        gpu_backend: gpu_backend_to_wire(snap.profile.gpu_backend),
        model_tier: model_tier_to_wire(snap.profile.model_tier),
        guard_state: idle_gpu_state_to_wire(snap.guard.state),
        flags,
        max_temp_c: snap.profile.max_temp_c,
        effective_memory_mib: snap.profile.effective_memory_mib,
        last_preemption_ms: snap.guard.last_preemption_ms,
        total_receipts: snap.total_receipts,
        total_micro_units: snap.total_micro_units,
        pending_settlements: snap.pending_settlements.min(u32::MAX as usize) as u32,
        open_inf_micro: snap.work_class_breakdown.open_inference.micro_units,
        rlvr_micro: snap.work_class_breakdown.rlvr_rollout_verify.micro_units,
        blind_eval_micro: snap.work_class_breakdown.blind_eval.micro_units,
        nullspace_micro: snap.work_class_breakdown.nullspace_delta_step.micro_units,
        node_id: snap.node_id.unwrap_or_default(),
        bound_wallet: snap.bound_wallet.unwrap_or_default(),
        relay_endpoint: snap.profile.transport.relay_endpoint,
    }
    .to_frame()
}

fn handle_bind(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = SiBindRequest::decode(payload) else {
        return SiBindResponse::error(STATUS_MALFORMED, "malformed SI_BIND payload").to_frame();
    };
    match svc.bind_wallet_direct(&req.node_id, &req.wallet_address) {
        Ok(res) => SiBindResponse {
            status: STATUS_OK,
            chain_id: res.chain_id.min(u64::from(u32::MAX)) as u32,
            qr_uri: res.qr_uri,
            err_msg: String::new(),
        }
        .to_frame(),
        Err(SiAtHomeError { kind, message }) => {
            SiBindResponse::error(error_kind_to_status(kind), message).to_frame()
        }
    }
}

fn handle_guard_step(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = SiGuardStepRequest::decode(payload) else {
        return SiGuardStepResponse::error(STATUS_MALFORMED).to_frame();
    };
    let res = svc.step_guard_direct(DirectGuardStepInput {
        game_foreground: req.game_foreground,
        ac_power_connected: req.ac_power_connected,
        gpu_temp_c: req.gpu_temp_c,
        now_ms: req.now_ms,
        preemption_elapsed_ms: req.preemption_elapsed_ms,
    });
    let mut flags = 0u8;
    if res.can_mine {
        flags |= GUARD_RESP_FLAG_CAN_MINE;
    }
    if res.preemption_within_sla {
        flags |= GUARD_RESP_FLAG_PREEMPTION_WITHIN_SLA;
    }
    SiGuardStepResponse {
        status: STATUS_OK,
        action: guard_action_to_wire(res.action, res.resumed_from_non_mining),
        guard_state: idle_gpu_state_to_wire(res.state),
        flags,
        last_preemption_ms: res.last_preemption_ms,
    }
    .to_frame()
}

fn handle_receipt(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = SiReceiptRequest::decode(payload) else {
        return SiReceiptResponse::error(STATUS_MALFORMED, "malformed SI_RECEIPT payload")
            .to_frame();
    };
    let Some(work_class) = work_class_from_wire(req.work_class) else {
        return SiReceiptResponse::error(
            STATUS_INVALID_INPUT,
            "work_class must be 0..=3",
        )
        .to_frame();
    };

    match svc.submit_receipt_direct(DirectReceiptInput {
        node_id: req.node_id,
        wallet_address: req.wallet_address,
        work_class,
        model_sha256: req.model_sha256,
        input_digest: req.input_digest,
        output_digest: req.output_digest,
        verified_tokens: req.verified_tokens,
        verified_rollouts_passed: req.verified_rollouts_passed,
        spot_check_seed: req.spot_check_seed,
        spot_check_passed: req.spot_check_passed,
        pq_attestation_hash: req.pq_attestation_hash,
        expected_digest: req.expected_digest,
    }) {
        Ok(res) => SiReceiptResponse {
            status: STATUS_OK,
            receipt_digest: res.receipt_digest,
            reward_micro_units: res.reward_micro_units,
            reward_wei: res.reward_wei,
            err_msg: String::new(),
        }
        .to_frame(),
        Err(SiAtHomeError { kind, message }) => {
            SiReceiptResponse::error(error_kind_to_status(kind), message).to_frame()
        }
    }
}

fn handle_slash(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = SiSlashRequest::decode(payload) else {
        return SiSlashResponse::error(STATUS_MALFORMED, "malformed SI_SLASH payload").to_frame();
    };
    match svc.slash_node_direct(&req.node_id, req.reason_hash) {
        Ok(res) => SiSlashResponse {
            status: STATUS_OK,
            reason_hash: res.reason_hash,
            err_msg: String::new(),
        }
        .to_frame(),
        Err(SiAtHomeError { kind, message }) => {
            SiSlashResponse::error(error_kind_to_status(kind), message).to_frame()
        }
    }
}

fn handle_promote(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = SiPromoteRequest::decode(payload) else {
        return SiPromoteResponse::error(STATUS_MALFORMED, "malformed SI_PROMOTE payload")
            .to_frame();
    };
    let Some(asset_kind) = MarketAssetKind::from_wire(req.asset_kind) else {
        return SiPromoteResponse::error(
            STATUS_INVALID_INPUT,
            "asset_kind must be 0..=6",
        )
        .to_frame();
    };

    match svc.promote_direct(DirectPromoteInput {
        asset_kind,
        content_sha256: req.content_sha256,
        parent_sha256: req.parent_sha256,
        base_expert_bank_sha256: req.base_expert_bank_sha256,
        max_overlay_bytes: req.max_overlay_bytes,
        rollback_on_canary_fail: req.rollback_on_canary_fail,
        sku_id: req.sku_id,
        namespace: req.namespace,
    }) {
        Ok(res) => SiPromoteResponse {
            status: STATUS_OK,
            manifest_digest: res.manifest_digest,
            overlay_digest: res.overlay_digest,
            err_msg: String::new(),
        }
        .to_frame(),
        Err(SiAtHomeError { kind, message }) => {
            SiPromoteResponse::error(error_kind_to_status(kind), message).to_frame()
        }
    }
}

fn handle_evo_commit(svc: &SiAtHomeService, payload: &[u8]) -> Vec<u8> {
    let Some(req) = EvoCommitRequest::decode(payload) else {
        return EvoCommitResponse::error(STATUS_MALFORMED, "malformed EVO_COMMIT payload")
            .to_frame();
    };

    let contribution_digest = canonical_commitment_digest(
        &req.node_id,
        &req.wallet_address,
        req.parent_epoch_id,
        &req.base_backbone_sha256,
        &req.parent_delta_sha256,
        &req.delta_sha256,
        usize::from(req.tensor_count),
        req.expert_diff_count,
        req.ortho_leak_ppm,
        &req.verifier_receipt_hash,
        &req.pq_attestation_hash,
    );

    if req.expert_diff_count != EVO_EXPERT_DIFFS_ALLOWED {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            format!(
                "expert_diff_count={} violates zero routed expert diff invariant",
                req.expert_diff_count
            ),
        )
        .to_frame();
    }
    if usize::from(req.tensor_count) != EVO_SUBSPACE_TENSOR_COUNT {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            format!(
                "tensor_count={} must equal EVO_SUBSPACE_TENSOR_COUNT ({EVO_SUBSPACE_TENSOR_COUNT})",
                req.tensor_count
            ),
        )
        .to_frame();
    }
    if req.ortho_leak_ppm > MAX_ORTHO_LEAK_PPM {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            format!(
                "ortho_leak_ppm={} exceeds MAX_ORTHO_LEAK_PPM ({MAX_ORTHO_LEAK_PPM})",
                req.ortho_leak_ppm
            ),
        )
        .to_frame();
    }
    if req.cosine_trust_bps < DEFAULT_MIN_COSINE_TRUST_BPS {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            format!(
                "cosine_trust_bps={} below minimum trust threshold ({DEFAULT_MIN_COSINE_TRUST_BPS})",
                req.cosine_trust_bps
            ),
        )
        .to_frame();
    }
    if AggregationMethod::from_wire(req.aggregation_method).is_none() {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            "aggregation_method must be 0 (TrimmedMean), 1 (Krum), or 2 (TiesRobust)",
        )
        .to_frame();
    }
    if req.base_backbone_sha256 == [0u8; 32]
        || req.parent_delta_sha256 == [0u8; 32]
        || req.delta_sha256 == [0u8; 32]
    {
        return EvoCommitResponse::rejected(
            STATUS_INVALID_INPUT,
            contribution_digest,
            "base_backbone_sha256, parent_delta_sha256, and delta_sha256 must be non-zero",
        )
        .to_frame();
    }

    match svc.submit_receipt_direct(DirectReceiptInput {
        node_id: req.node_id,
        wallet_address: req.wallet_address,
        work_class: WorkClass::NullspaceDeltaStep,
        model_sha256: req.base_backbone_sha256,
        input_digest: req.parent_delta_sha256,
        output_digest: req.delta_sha256,
        verified_tokens: req.verified_tokens,
        verified_rollouts_passed: req.verified_rollouts_passed,
        spot_check_seed: req.verifier_receipt_hash,
        spot_check_passed: true,
        pq_attestation_hash: req.pq_attestation_hash,
        expected_digest: [0u8; 32],
    }) {
        Ok(res) => EvoCommitResponse {
            status: STATUS_OK,
            accepted: true,
            contribution_digest,
            receipt_digest: res.receipt_digest,
            reward_micro_units: res.reward_micro_units,
            reject_reason: String::new(),
        }
        .to_frame(),
        Err(SiAtHomeError { kind, message }) => {
            EvoCommitResponse::rejected(error_kind_to_status(kind), contribution_digest, message)
                .to_frame()
        }
    }
}

/// Canonical Hanzo L1 chain ID as `u32` for pure binary ZAP responses.
pub const fn canonical_chain_id_u32() -> u32 {
    HANZO_L1_CHAIN_ID as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home::{
        HardwareProbe, BC250_GDDR6_BANDWIDTH_GBPS, MAINNET_RELAY_ENDPOINT,
    };
    use crate::si_at_home_api::WEI_PER_MICRO_UNIT;
    use std::sync::Arc;

    const VEC_OPEN_INFERENCE_HEX: &str =
        "0d7a80c2c9ca9bc98ecee564d222fd3b08c5b0d7eadaaf2cd5d9d366dc2a8b79";
    const VEC_OPEN_INFERENCE_WALLET: &str = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
    const EVM_WALLET_OTHER: &str = "0x1111111111111111111111111111111111111111";

    fn assert_zero_json_zero_http(frame: &[u8], label: &str) {
        assert_eq!(&frame[0..4], ZAP_MAGIC, "{label}: must begin with ZAP\\0");
        assert!(
            !frame.contains(&b'{') && !frame.contains(&b'}'),
            "{label}: binary ZAP frame must contain ZERO JSON braces"
        );
        assert!(
            !frame.windows(5).any(|w| w == b"HTTP/"),
            "{label}: binary ZAP frame must contain ZERO HTTP/ signatures"
        );
    }

    fn bc250_probe() -> HardwareProbe {
        HardwareProbe {
            hardware_class: HardwareClass::Bc250Ps5Apu,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
            nvme_mmap_supported: true,
            cpu_cores: 12,
            has_battery: false,
        }
    }

    #[test]
    fn envelope_matches_quasar_zap_and_hanzo_zap_frame_type_byte_for_byte() {
        for (op, payload) in [
            (ZAP_OP_SI_STATUS, &[][..]),
            (ZAP_OP_SI_STATUS_RESP, &[0x01, 0x02, 0x03, 0x04][..]),
            (ZAP_OP_SI_BIND, b"hello-binary"),
            (ZAP_OP_SI_PROMOTE_RESP, &[0xAA; 65]),
        ] {
            let ours = encode_frame(op, payload);
            let quasar = crate::ha::quasar_zap::encode_zap_raw(op, payload);
            assert_eq!(ours, quasar, "op {op:#x} envelope must match quasar_zap");
            assert_eq!(hanzo_zap::frame_type(&ours), Some(op));
            assert_eq!(peek_op(&ours), Some(op));
            assert_eq!(decode_frame(&ours), Some((op, payload)));
            assert_eq!(
                crate::ha::quasar_zap::decode_zap_raw(&ours),
                Some((op, payload.to_vec()))
            );
            assert_zero_json_zero_http(&ours, "envelope");
        }
    }

    #[test]
    fn all_enum_wire_mappings_round_trip() {
        for (i, v) in [
            HardwareClass::Bc250Ps5Apu,
            HardwareClass::XboxSeriesXDevMode,
            HardwareClass::XboxSeriesSDevMode,
            HardwareClass::RogXboxAllyX,
            HardwareClass::GamingPcDiscrete,
            HardwareClass::AppleSiliconUnified,
            HardwareClass::GenericLinux,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(hardware_class_to_wire(v), i as u8);
            assert_eq!(hardware_class_from_wire(i as u8), Some(v));
        }
        assert_eq!(hardware_class_from_wire(7), None);

        for (i, v) in [
            GpuBackend::Vulkan,
            GpuBackend::WgpuDx12,
            GpuBackend::Metal,
            GpuBackend::Cuda,
            GpuBackend::Rocm,
            GpuBackend::Cpu,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(gpu_backend_to_wire(v), i as u8);
            assert_eq!(gpu_backend_from_wire(i as u8), Some(v));
        }
        assert_eq!(gpu_backend_from_wire(6), None);

        for (i, v) in [
            ModelTier::Zen7Nano,
            ModelTier::Zen7Mini,
            ModelTier::Zen7_35bA3b,
            ModelTier::Zen8,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(model_tier_to_wire(v), i as u8);
            assert_eq!(model_tier_from_wire(i as u8), Some(v));
        }
        assert_eq!(model_tier_from_wire(4), None);

        for (i, v) in [
            IdleGpuState::IdleMining,
            IdleGpuState::EvictingForGame,
            IdleGpuState::PausedForGame,
            IdleGpuState::Cooldown,
            IdleGpuState::PausedForBattery,
            IdleGpuState::ThermalThrottled,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(idle_gpu_state_to_wire(v), i as u8);
            assert_eq!(idle_gpu_state_from_wire(i as u8), Some(v));
        }
        assert_eq!(idle_gpu_state_from_wire(6), None);

        assert_eq!(guard_action_to_wire(GuardAction::AllowMining, false), 0);
        assert_eq!(guard_action_to_wire(GuardAction::EvictImmediately, false), 1);
        assert_eq!(guard_action_to_wire(GuardAction::HoldPaused, false), 2);
        assert_eq!(guard_action_to_wire(GuardAction::WaitCooldown, false), 3);
        assert_eq!(guard_action_to_wire(GuardAction::PauseBattery, false), 4);
        assert_eq!(guard_action_to_wire(GuardAction::ThrottleThermal, false), 5);
        assert_eq!(guard_action_to_wire(GuardAction::AllowMining, true), 0);
        for code in 0..=6 {
            assert!(guard_action_from_wire(code).is_some());
        }
        assert_eq!(guard_action_from_wire(7), None);

        for (i, v) in [
            WorkClass::OpenInference,
            WorkClass::RlvrRolloutVerify,
            WorkClass::BlindEval,
            WorkClass::NullspaceDeltaStep,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(work_class_to_wire(v), i as u8);
            assert_eq!(work_class_from_wire(i as u8), Some(v));
        }
        assert_eq!(work_class_from_wire(4), None);

        for (i, v) in [
            MarketAssetKind::Hmem,
            MarketAssetKind::Agent,
            MarketAssetKind::Expert,
            MarketAssetKind::Dataset,
            MarketAssetKind::Skill,
            MarketAssetKind::Nft,
            MarketAssetKind::Compute,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(v.to_wire(), i as u8);
            assert_eq!(MarketAssetKind::from_wire(i as u8), Some(v));
        }
        assert_eq!(MarketAssetKind::from_wire(7), None);
    }

    #[test]
    fn pure_binary_round_trip_all_six_opcode_pairs_zero_json_zero_http() {
        // 1. 0x50 / 0x51 STATUS
        let st_req_f = SiStatusRequest.to_frame();
        assert_zero_json_zero_http(&st_req_f, "0x50");
        assert_eq!(st_req_f.len(), 24);
        let (op, pl) = decode_frame(&st_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_STATUS);
        assert_eq!(SiStatusRequest::decode(pl), Some(SiStatusRequest));

        let st_resp = SiStatusResponse {
            status: STATUS_OK,
            chain_id: canonical_chain_id_u32(),
            hw_class: 0,
            gpu_backend: 0,
            model_tier: 1,
            guard_state: 0,
            flags: STATUS_FLAG_CAN_MINE | STATUS_FLAG_PREEMPTION_WITHIN_SLA,
            max_temp_c: 82,
            effective_memory_mib: 16_384,
            last_preemption_ms: Some(280),
            total_receipts: 3,
            total_micro_units: 75_000,
            pending_settlements: 2,
            open_inf_micro: 25_000,
            rlvr_micro: 20_000,
            blind_eval_micro: 15_000,
            nullspace_micro: 15_000,
            node_id: "bc250-home-01".into(),
            bound_wallet: VEC_OPEN_INFERENCE_WALLET.into(),
            relay_endpoint: MAINNET_RELAY_ENDPOINT.into(),
        };
        let st_resp_f = st_resp.to_frame();
        assert_zero_json_zero_http(&st_resp_f, "0x51");
        let (op, pl) = decode_frame(&st_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_STATUS_RESP);
        assert_eq!(SiStatusResponse::decode(pl).unwrap(), st_resp);

        // 2. 0x52 / 0x53 BIND
        let bind_req = SiBindRequest {
            node_id: "bc250-home-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };
        let bind_req_f = bind_req.to_frame();
        assert_zero_json_zero_http(&bind_req_f, "0x52");
        let (op, pl) = decode_frame(&bind_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_BIND);
        assert_eq!(SiBindRequest::decode(pl).unwrap(), bind_req);

        let bind_resp = SiBindResponse {
            status: STATUS_OK,
            chain_id: canonical_chain_id_u32(),
            qr_uri: format!(
                "hanzo://si-at-home/bind?node=bc250-home-01&wallet={VEC_OPEN_INFERENCE_WALLET}&chain=36963"
            ),
            err_msg: String::new(),
        };
        let bind_resp_f = bind_resp.to_frame();
        assert_zero_json_zero_http(&bind_resp_f, "0x53");
        let (op, pl) = decode_frame(&bind_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_BIND_RESP);
        assert_eq!(SiBindResponse::decode(pl).unwrap(), bind_resp);

        // 3. 0x54 / 0x55 GUARD_STEP
        let guard_req = SiGuardStepRequest {
            game_foreground: true,
            ac_power_connected: true,
            gpu_temp_c: 64,
            now_ms: 10_280,
            preemption_elapsed_ms: Some(280),
        };
        let guard_req_f = guard_req.to_frame();
        assert_zero_json_zero_http(&guard_req_f, "0x54");
        let (op, pl) = decode_frame(&guard_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_GUARD_STEP);
        assert_eq!(pl.len(), 18);
        assert_eq!(SiGuardStepRequest::decode(pl).unwrap(), guard_req);

        let guard_resp = SiGuardStepResponse {
            status: STATUS_OK,
            action: GUARD_ACTION_HOLD_PREEMPTED,
            guard_state: 1,
            flags: GUARD_RESP_FLAG_PREEMPTION_WITHIN_SLA,
            last_preemption_ms: Some(280),
        };
        let guard_resp_f = guard_resp.to_frame();
        assert_zero_json_zero_http(&guard_resp_f, "0x55");
        let (op, pl) = decode_frame(&guard_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_GUARD_STEP_RESP);
        assert_eq!(pl.len(), 12);
        assert_eq!(SiGuardStepResponse::decode(pl).unwrap(), guard_resp);

        // 4. 0x56 / 0x57 RECEIPT
        let rcpt_req = SiReceiptRequest {
            work_class: 0,
            spot_check_passed: true,
            verified_tokens: 12_500,
            verified_rollouts_passed: 0,
            model_sha256: [0x11; 32],
            input_digest: [0x22; 32],
            output_digest: [0x33; 32],
            spot_check_seed: [0x44; 32],
            pq_attestation_hash: [0x55; 32],
            expected_digest: [0x00; 32],
            node_id: "bc250-home-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };
        let rcpt_req_f = rcpt_req.to_frame();
        assert_zero_json_zero_http(&rcpt_req_f, "0x56");
        let (op, pl) = decode_frame(&rcpt_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_RECEIPT);
        assert_eq!(SiReceiptRequest::decode(pl).unwrap(), rcpt_req);

        let mut vec_bytes = [0u8; 32];
        hex::decode_to_slice(VEC_OPEN_INFERENCE_HEX, &mut vec_bytes).unwrap();
        let rcpt_resp = SiReceiptResponse {
            status: STATUS_OK,
            receipt_digest: vec_bytes,
            reward_micro_units: 25_000,
            reward_wei: 25_000u128 * WEI_PER_MICRO_UNIT,
            err_msg: String::new(),
        };
        let rcpt_resp_f = rcpt_resp.to_frame();
        assert_zero_json_zero_http(&rcpt_resp_f, "0x57");
        let (op, pl) = decode_frame(&rcpt_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_RECEIPT_RESP);
        assert_eq!(SiReceiptResponse::decode(pl).unwrap(), rcpt_resp);

        // 5. 0x58 / 0x59 SLASH
        let slash_req = SiSlashRequest {
            reason_hash: [0xAB; 32],
            node_id: "rogue-node-1".into(),
        };
        let slash_req_f = slash_req.to_frame();
        assert_zero_json_zero_http(&slash_req_f, "0x58");
        let (op, pl) = decode_frame(&slash_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_SLASH);
        assert_eq!(SiSlashRequest::decode(pl).unwrap(), slash_req);

        let slash_resp = SiSlashResponse {
            status: STATUS_OK,
            reason_hash: [0xAB; 32],
            err_msg: String::new(),
        };
        let slash_resp_f = slash_resp.to_frame();
        assert_zero_json_zero_http(&slash_resp_f, "0x59");
        let (op, pl) = decode_frame(&slash_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_SLASH_RESP);
        assert_eq!(SiSlashResponse::decode(pl).unwrap(), slash_resp);

        // 6. 0x5A / 0x5B PROMOTE
        let promo_req = SiPromoteRequest {
            asset_kind: MarketAssetKind::Hmem.to_wire(),
            content_sha256: [0x12; 32],
            parent_sha256: [0x34; 32],
            base_expert_bank_sha256: [0x56; 32],
            max_overlay_bytes: 64 * 1024 * 1024,
            rollback_on_canary_fail: true,
            sku_id: "zen7-mini-hmem-v1".into(),
            namespace: "hanzo.mainnet".into(),
        };
        let promo_req_f = promo_req.to_frame();
        assert_zero_json_zero_http(&promo_req_f, "0x5A");
        let (op, pl) = decode_frame(&promo_req_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_PROMOTE);
        assert_eq!(SiPromoteRequest::decode(pl).unwrap(), promo_req);

        let promo_resp = SiPromoteResponse {
            status: STATUS_OK,
            manifest_digest: [0x88; 32],
            overlay_digest: [0x99; 32],
            err_msg: String::new(),
        };
        let promo_resp_f = promo_resp.to_frame();
        assert_zero_json_zero_http(&promo_resp_f, "0x5B");
        let (op, pl) = decode_frame(&promo_resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_PROMOTE_RESP);
        assert_eq!(SiPromoteResponse::decode(pl).unwrap(), promo_resp);
    }

    #[test]
    fn dispatch_returns_unavailable_and_malformed_statuses() {
        // Unavailable when service is None.
        let resp_f = dispatch(None, &SiStatusRequest.to_frame()).unwrap();
        let (op, pl) = decode_frame(&resp_f).unwrap();
        assert_eq!(op, ZAP_OP_SI_STATUS_RESP);
        assert_eq!(SiStatusResponse::decode(pl).unwrap().status, STATUS_UNAVAILABLE);

        // Non-SI op returns None so socket falls through to other handlers.
        let rpc_req = hanzo_zap::encode_request(&hanzo_zap::Request {
            method: "GET".into(),
            target: "/healthz".into(),
            headers: vec![],
            body: vec![],
        });
        assert!(dispatch(None, &rpc_req).is_none());

        // Malformed payloads return STATUS_MALFORMED (8).
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());
        for (op, expected_resp_op) in [
            (ZAP_OP_SI_STATUS, ZAP_OP_SI_STATUS_RESP),
            (ZAP_OP_SI_BIND, ZAP_OP_SI_BIND_RESP),
            (ZAP_OP_SI_GUARD_STEP, ZAP_OP_SI_GUARD_STEP_RESP),
            (ZAP_OP_SI_RECEIPT, ZAP_OP_SI_RECEIPT_RESP),
            (ZAP_OP_SI_SLASH, ZAP_OP_SI_SLASH_RESP),
            (ZAP_OP_SI_PROMOTE, ZAP_OP_SI_PROMOTE_RESP),
            (OP_EVO_COMMIT_REQ, OP_EVO_COMMIT_RESP),
        ] {
            let bad = encode_frame(op, &[0xFF, 0xFE, 0xFD]);
            let resp = dispatch(Some(&svc), &bad).unwrap();
            let (got_op, pl) = decode_frame(&resp).unwrap();
            assert_eq!(got_op, expected_resp_op);
            assert_eq!(pl[0], STATUS_MALFORMED, "op {op:#x} must return STATUS_MALFORMED");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_unix_socket_pure_binary_zap_end_to_end_and_cross_language_vector() {
        use tokio::net::{UnixListener, UnixStream};

        let tmp = tempfile::tempdir().unwrap();
        let svc = Arc::new(SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe()));
        let table = Arc::new(crate::table::Table::new(vec![svc.clone()]));
        let daemon = Arc::new(crate::daemon::Daemon {
            table,
            verifier: Arc::new(crate::auth::Verifier::new("https://hanzo.ai".into())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of(
                "{}", "{}",
            )))),
            apps: Arc::new(crate::app_services::AppServices::new()),
            events: crate::events::StateBus::detached(),
            si_at_home: Some(svc.clone()),
        });

        let sock_path = tmp.path().join("hanzod.zap.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = tokio::spawn(crate::socket::serve(listener, daemon));

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();

        async fn roundtrip(stream: &mut UnixStream, req_frame: &[u8]) -> (u16, Vec<u8>, Vec<u8>) {
            write_stream_frame(stream, req_frame).await.unwrap();
            let resp_frame = read_stream_frame(stream)
                .await
                .unwrap()
                .expect("expected binary ZAP response frame");
            let (op, pl) = decode_frame(&resp_frame).expect("valid ZAP binary envelope");
            (op, pl.to_vec(), resp_frame)
        }

        // 1. 0x50 -> 0x51 initial STATUS
        let (op, pl, raw) = roundtrip(&mut stream, &SiStatusRequest.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_STATUS_RESP);
        assert_zero_json_zero_http(&raw, "live 0x51 initial");
        let st = SiStatusResponse::decode(&pl).unwrap();
        assert_eq!(st.status, STATUS_OK);
        assert_eq!(st.chain_id, canonical_chain_id_u32());
        assert_eq!(st.hw_class, hardware_class_to_wire(HardwareClass::Bc250Ps5Apu));
        assert_eq!(st.gpu_backend, gpu_backend_to_wire(GpuBackend::Vulkan));
        assert_eq!(st.model_tier, model_tier_to_wire(ModelTier::Zen7Mini));
        assert_eq!(st.guard_state, 0);
        assert!(st.can_mine());
        assert!(st.preemption_within_sla());
        assert!(!st.slashed());
        assert!(!st.ac_power_required());
        assert_eq!(st.max_temp_c, 82);
        assert_eq!(st.effective_memory_mib, 16 * 1024);
        assert_eq!(st.last_preemption_ms, None);
        assert_eq!(st.total_receipts, 0);
        assert_eq!(st.total_micro_units, 0);
        assert_eq!(st.pending_settlements, 0);
        assert!(st.node_id.is_empty());
        assert!(st.bound_wallet.is_empty());
        assert_eq!(st.relay_endpoint, MAINNET_RELAY_ENDPOINT);

        // 2. 0x52 -> 0x53 BIND (valid + invalid wallet)
        let bad_bind = SiBindRequest {
            node_id: "bc250-home-01".into(),
            wallet_address: "/etc/passwd".into(),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &bad_bind.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_BIND_RESP);
        assert_zero_json_zero_http(&raw, "live 0x53 bad wallet");
        let bad_bind_resp = SiBindResponse::decode(&pl).unwrap();
        assert_eq!(bad_bind_resp.status, STATUS_INVALID_INPUT);
        assert!(!bad_bind_resp.err_msg.is_empty());

        let bind_req = SiBindRequest {
            node_id: "bc250-home-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &bind_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_BIND_RESP);
        assert_zero_json_zero_http(&raw, "live 0x53 ok");
        let bind_resp = SiBindResponse::decode(&pl).unwrap();
        assert_eq!(bind_resp.status, STATUS_OK);
        assert_eq!(bind_resp.chain_id, canonical_chain_id_u32());
        assert_eq!(
            bind_resp.qr_uri,
            format!(
                "hanzo://si-at-home/bind?node=bc250-home-01&wallet={VEC_OPEN_INFERENCE_WALLET}&chain=36963"
            )
        );
        assert!(bind_resp.err_msg.is_empty());

        // 3. 0x54 -> 0x55 GUARD_STEP (<1s game preemption lifecycle + resume)
        let g1_req = SiGuardStepRequest {
            game_foreground: true,
            ac_power_connected: true,
            gpu_temp_c: 62,
            now_ms: 10_000,
            preemption_elapsed_ms: None,
        };
        let (op, pl, raw) = roundtrip(&mut stream, &g1_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_GUARD_STEP_RESP);
        assert_zero_json_zero_http(&raw, "live 0x55 preempt");
        let g1 = SiGuardStepResponse::decode(&pl).unwrap();
        assert_eq!(g1.status, STATUS_OK);
        assert_eq!(g1.action, GUARD_ACTION_PREEMPT_IMMEDIATE);
        assert_eq!(g1.guard_state, 1);
        assert!(!g1.can_mine());
        assert!(g1.preemption_within_sla());
        assert_eq!(g1.last_preemption_ms, None);

        let g2_req = SiGuardStepRequest {
            game_foreground: true,
            ac_power_connected: true,
            gpu_temp_c: 64,
            now_ms: 10_280,
            preemption_elapsed_ms: Some(280),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &g2_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_GUARD_STEP_RESP);
        assert_zero_json_zero_http(&raw, "live 0x55 evicted");
        let g2 = SiGuardStepResponse::decode(&pl).unwrap();
        assert_eq!(g2.status, STATUS_OK);
        assert_eq!(g2.action, GUARD_ACTION_HOLD_PREEMPTED);
        assert_eq!(g2.guard_state, 2);
        assert!(!g2.can_mine());
        assert!(g2.preemption_within_sla());
        assert_eq!(g2.last_preemption_ms, Some(280));

        // Game exits -> cooldown (3) -> resume mining (action = 0 = AllowMining).
        let g3_req = SiGuardStepRequest {
            game_foreground: false,
            ac_power_connected: true,
            gpu_temp_c: 60,
            now_ms: 20_000,
            preemption_elapsed_ms: None,
        };
        let (_, pl, _) = roundtrip(&mut stream, &g3_req.to_frame()).await;
        let g3 = SiGuardStepResponse::decode(&pl).unwrap();
        assert_eq!(g3.action, GUARD_ACTION_HOLD_COOLDOWN);
        assert_eq!(g3.guard_state, 3);

        let g4_req = SiGuardStepRequest {
            game_foreground: false,
            ac_power_connected: true,
            gpu_temp_c: 55,
            now_ms: 55_000,
            preemption_elapsed_ms: None,
        };
        let (_, pl, _) = roundtrip(&mut stream, &g4_req.to_frame()).await;
        let g4 = SiGuardStepResponse::decode(&pl).unwrap();
        assert_eq!(g4.action, GUARD_ACTION_CONTINUE_MINING);
        assert_eq!(g4.guard_state, 0);
        assert!(g4.can_mine());

        // 4. 0x56 -> 0x57 RECEIPT: EXACT cross-language SHA-256 vector
        //    `0x0d7a80c2c9ca9bc98ecee564d222fd3b08c5b0d7eadaaf2cd5d9d366dc2a8b79`!
        let vec_req = SiReceiptRequest {
            work_class: work_class_to_wire(WorkClass::OpenInference),
            spot_check_passed: true,
            verified_tokens: 12_500,
            verified_rollouts_passed: 0,
            model_sha256: [0x11; 32],
            input_digest: [0x22; 32],
            output_digest: [0x33; 32],
            spot_check_seed: [0x44; 32],
            pq_attestation_hash: [0x55; 32],
            expected_digest: [0x00; 32], // compute
            node_id: "bc250-home-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &vec_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_RECEIPT_RESP);
        assert_zero_json_zero_http(&raw, "live 0x57 cross-language vector");
        let rcpt_ok = SiReceiptResponse::decode(&pl).unwrap();
        assert_eq!(rcpt_ok.status, STATUS_OK);
        assert_eq!(hex::encode(rcpt_ok.receipt_digest), VEC_OPEN_INFERENCE_HEX);
        assert_eq!(rcpt_ok.reward_micro_units, 25_000);
        assert_eq!(rcpt_ok.reward_wei, 25_000u128 * WEI_PER_MICRO_UNIT);
        assert!(rcpt_ok.err_msg.is_empty());

        // Replay of the exact same receipt -> STATUS_DUPLICATE_REPLAY (3)!
        let (op, pl, raw) = roundtrip(&mut stream, &vec_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_RECEIPT_RESP);
        assert_zero_json_zero_http(&raw, "live 0x57 replay");
        let replay = SiReceiptResponse::decode(&pl).unwrap();
        assert_eq!(replay.status, STATUS_DUPLICATE_REPLAY);

        // Wallet mismatch -> STATUS_WALLET_MISMATCH (5).
        let wrong_wallet = SiReceiptRequest {
            wallet_address: EVM_WALLET_OTHER.into(),
            output_digest: [0x35; 32],
            ..vec_req.clone()
        };
        let (_, pl, _) = roundtrip(&mut stream, &wrong_wallet.to_frame()).await;
        assert_eq!(
            SiReceiptResponse::decode(&pl).unwrap().status,
            STATUS_WALLET_MISMATCH
        );

        // Spot-check failure -> STATUS_SPOT_CHECK_FAILED (4).
        let failed_spot = SiReceiptRequest {
            spot_check_passed: false,
            output_digest: [0x36; 32],
            ..vec_req.clone()
        };
        let (_, pl, _) = roundtrip(&mut stream, &failed_spot.to_frame()).await;
        assert_eq!(
            SiReceiptResponse::decode(&pl).unwrap().status,
            STATUS_SPOT_CHECK_FAILED
        );

        // Zero reward -> STATUS_ZERO_REWARD (6).
        let zero_reward = SiReceiptRequest {
            verified_tokens: 0,
            output_digest: [0x37; 32],
            ..vec_req.clone()
        };
        let (_, pl, _) = roundtrip(&mut stream, &zero_reward.to_frame()).await;
        assert_eq!(
            SiReceiptResponse::decode(&pl).unwrap().status,
            STATUS_ZERO_REWARD
        );

        // Mismatched expected_digest -> STATUS_INVALID_INPUT (1).
        let bad_expected = SiReceiptRequest {
            expected_digest: [0xEE; 32],
            output_digest: [0x38; 32],
            ..vec_req.clone()
        };
        let (_, pl, _) = roundtrip(&mut stream, &bad_expected.to_frame()).await;
        assert_eq!(
            SiReceiptResponse::decode(&pl).unwrap().status,
            STATUS_INVALID_INPUT
        );

        // 5. 0x58 -> 0x59 Mugen SLASH + verify status=2 on subsequent receipt & bind
        let slash_req = SiSlashRequest {
            reason_hash: [0xDE; 32],
            node_id: "bc250-home-01".into(),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &slash_req.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_SLASH_RESP);
        assert_zero_json_zero_http(&raw, "live 0x59 slash");
        let slash_resp = SiSlashResponse::decode(&pl).unwrap();
        assert_eq!(slash_resp.status, STATUS_OK);
        assert_eq!(slash_resp.reason_hash, [0xDE; 32]);
        assert!(slash_resp.err_msg.is_empty());

        // Subsequent receipt from slashed node -> STATUS_SLASHED (2).
        let post_slash_rcpt = SiReceiptRequest {
            output_digest: [0x39; 32],
            ..vec_req.clone()
        };
        let (_, pl, _) = roundtrip(&mut stream, &post_slash_rcpt.to_frame()).await;
        assert_eq!(SiReceiptResponse::decode(&pl).unwrap().status, STATUS_SLASHED);

        // Subsequent bind from slashed node -> STATUS_SLASHED (2).
        let (_, pl, _) = roundtrip(&mut stream, &bind_req.to_frame()).await;
        assert_eq!(SiBindResponse::decode(&pl).unwrap().status, STATUS_SLASHED);

        // Updated 0x50 -> 0x51 STATUS reflects binding, preemption, receipt, and slash!
        let (_, pl, raw) = roundtrip(&mut stream, &SiStatusRequest.to_frame()).await;
        assert_zero_json_zero_http(&raw, "live 0x51 updated");
        let st2 = SiStatusResponse::decode(&pl).unwrap();
        assert_eq!(st2.status, STATUS_OK);
        assert!(st2.slashed());
        assert_eq!(st2.node_id, "bc250-home-01");
        assert_eq!(st2.bound_wallet, VEC_OPEN_INFERENCE_WALLET);
        assert_eq!(st2.last_preemption_ms, Some(280));
        assert_eq!(st2.total_receipts, 1);
        assert_eq!(st2.total_micro_units, 25_000);
        assert_eq!(st2.open_inf_micro, 25_000);
        assert_eq!(st2.pending_settlements, 2); // 1 receipt + 1 slash

        // 6. 0x5A -> 0x5B PROMOTE
        // Reject zero parent for Hmem (0) and Expert (2).
        for kind in [MarketAssetKind::Hmem, MarketAssetKind::Expert] {
            let zero_parent = SiPromoteRequest {
                asset_kind: kind.to_wire(),
                content_sha256: [0x12; 32],
                parent_sha256: [0x00; 32],
                base_expert_bank_sha256: [0x56; 32],
                max_overlay_bytes: 32 * 1024 * 1024,
                rollback_on_canary_fail: true,
                sku_id: "zen7-overlay-01".into(),
                namespace: "hanzo.mainnet".into(),
            };
            let (op, pl, raw) = roundtrip(&mut stream, &zero_parent.to_frame()).await;
            assert_eq!(op, ZAP_OP_SI_PROMOTE_RESP);
            assert_zero_json_zero_http(&raw, "live 0x5B reject zero parent");
            let resp = SiPromoteResponse::decode(&pl).unwrap();
            assert_eq!(resp.status, STATUS_INVALID_INPUT);
            assert_eq!(resp.manifest_digest, [0u8; 32]);
            assert_eq!(resp.overlay_digest, [0u8; 32]);
            assert!(!resp.err_msg.is_empty());
        }

        // Valid Hmem promotion with non-zero parent -> STATUS_OK with non-zero manifest & overlay digests.
        let ok_hmem = SiPromoteRequest {
            asset_kind: MarketAssetKind::Hmem.to_wire(),
            content_sha256: [0x12; 32],
            parent_sha256: [0x34; 32],
            base_expert_bank_sha256: [0x56; 32],
            max_overlay_bytes: 64 * 1024 * 1024,
            rollback_on_canary_fail: true,
            sku_id: "zen7-mini-hmem-v1".into(),
            namespace: "hanzo.mainnet".into(),
        };
        let (op, pl, raw) = roundtrip(&mut stream, &ok_hmem.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_PROMOTE_RESP);
        assert_eq!(&raw[0..4], ZAP_MAGIC);
        assert!(!raw.windows(5).any(|w| w == b"HTTP/"));
        let promo_ok = SiPromoteResponse::decode(&pl).unwrap();
        assert_eq!(promo_ok.status, STATUS_OK);
        assert_ne!(promo_ok.manifest_digest, [0u8; 32]);
        assert_ne!(promo_ok.overlay_digest, [0u8; 32]);
        assert!(promo_ok.err_msg.is_empty());

        // Valid Dataset (root asset, zero parent & zero expert bank) -> STATUS_OK, zero overlay_digest.
        let ok_dataset = SiPromoteRequest {
            asset_kind: MarketAssetKind::Dataset.to_wire(),
            content_sha256: [0x77; 32],
            parent_sha256: [0x00; 32],
            base_expert_bank_sha256: [0x00; 32],
            max_overlay_bytes: 0,
            rollback_on_canary_fail: false,
            sku_id: "rlvr-verifiable-math-v1".into(),
            namespace: "hanzo.datasets".into(),
        };
        let (op, pl, _) = roundtrip(&mut stream, &ok_dataset.to_frame()).await;
        assert_eq!(op, ZAP_OP_SI_PROMOTE_RESP);
        let ds_ok = SiPromoteResponse::decode(&pl).unwrap();
        assert_eq!(ds_ok.status, STATUS_OK);
        assert_ne!(ds_ok.manifest_digest, [0u8; 32]);
        assert_eq!(ds_ok.overlay_digest, [0u8; 32]);

        // Both valid promotions were persisted to promotions.jsonl.
        assert_eq!(svc.promotion_entries().len(), 2);

        srv.abort();
    }

    #[test]
    fn evo_commit_0x5c_to_0x5d_binary_round_trip_accepts_valid_and_rejects_expert_diffs_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        let ok_req = EvoCommitRequest {
            parent_epoch_id: 7,
            tensor_count: EVO_SUBSPACE_TENSOR_COUNT as u16,
            expert_diff_count: 0,
            ortho_leak_ppm: 3,
            cosine_trust_bps: 8500,
            aggregation_method: AggregationMethod::TrimmedMean.to_wire(),
            verified_tokens: 57,
            verified_rollouts_passed: 1,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0x22; 32],
            delta_sha256: [0x33; 32],
            verifier_receipt_hash: [0x44; 32],
            pq_attestation_hash: [0x55; 32],
            node_id: "bc250-evo-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };

        let req_frame = ok_req.to_frame();
        assert_zero_json_zero_http(&req_frame, "0x5C evo commit req");
        let (req_op, req_pl) = decode_frame(&req_frame).unwrap();
        assert_eq!(req_op, OP_EVO_COMMIT_REQ);
        assert_eq!(EvoCommitRequest::decode(req_pl).unwrap(), ok_req);

        let resp_frame = dispatch(Some(&svc), &req_frame).expect("0x5C must dispatch");
        assert_eq!(&resp_frame[0..4], ZAP_MAGIC);
        assert!(!resp_frame.windows(5).any(|w| w == b"HTTP/"));
        let (resp_op, resp_pl) = decode_frame(&resp_frame).unwrap();
        assert_eq!(resp_op, OP_EVO_COMMIT_RESP);

        let resp = EvoCommitResponse::decode(resp_pl).unwrap();
        assert_eq!(resp_pl.len(), 76 + resp.reject_reason.len());
        assert_eq!(resp.status, STATUS_OK);
        assert!(resp.accepted);
        assert!(resp.reject_reason.is_empty());
        assert_ne!(resp.contribution_digest, [0u8; 32]);
        assert_ne!(resp.receipt_digest, [0u8; 32]);
        assert_eq!(resp.reward_micro_units, 57 * 4 + 10_000);

        let expected_contrib_digest = canonical_commitment_digest(
            &ok_req.node_id,
            &ok_req.wallet_address,
            ok_req.parent_epoch_id,
            &ok_req.base_backbone_sha256,
            &ok_req.parent_delta_sha256,
            &ok_req.delta_sha256,
            usize::from(ok_req.tensor_count),
            ok_req.expert_diff_count,
            ok_req.ortho_leak_ppm,
            &ok_req.verifier_receipt_hash,
            &ok_req.pq_attestation_hash,
        );
        assert_eq!(resp.contribution_digest, expected_contrib_digest);

        // Verify NullspaceDeltaStep receipt persisted and settled in service status.
        let snap = svc.status_snapshot();
        assert_eq!(snap.total_receipts, 1);
        assert_eq!(snap.work_class_breakdown.nullspace_delta_step.receipts, 1);
        assert_eq!(
            snap.work_class_breakdown.nullspace_delta_step.micro_units,
            resp.reward_micro_units
        );

        // Fail-closed rejection when expert_diff_count > 0.
        let bad_expert = EvoCommitRequest {
            expert_diff_count: 1,
            delta_sha256: [0x34; 32],
            ..ok_req.clone()
        };
        let bad_frame = bad_expert.to_frame();
        assert_zero_json_zero_http(&bad_frame, "0x5C evo commit bad expert");
        let bad_resp_frame = dispatch(Some(&svc), &bad_frame).expect("0x5C must dispatch");
        assert_eq!(&bad_resp_frame[0..4], ZAP_MAGIC);
        assert!(!bad_resp_frame.windows(5).any(|w| w == b"HTTP/"));
        let (bad_op, bad_pl) = decode_frame(&bad_resp_frame).unwrap();
        assert_eq!(bad_op, OP_EVO_COMMIT_RESP);
        let bad_resp = EvoCommitResponse::decode(bad_pl).unwrap();
        assert_eq!(bad_pl.len(), 76 + bad_resp.reject_reason.len());
        assert_eq!(bad_resp.status, STATUS_INVALID_INPUT);
        assert!(!bad_resp.accepted);
        assert_eq!(bad_resp.receipt_digest, [0u8; 32]);
        assert_eq!(bad_resp.reward_micro_units, 0);
        assert!(bad_resp.reject_reason.contains("expert_diff_count"));

        // Fail-closed rejection when ortho_leak_ppm > 10.
        let bad_leak = EvoCommitRequest {
            ortho_leak_ppm: 11,
            delta_sha256: [0x35; 32],
            ..ok_req.clone()
        };
        let leak_resp_frame = dispatch(Some(&svc), &bad_leak.to_frame()).unwrap();
        let (_, leak_pl) = decode_frame(&leak_resp_frame).unwrap();
        let leak_resp = EvoCommitResponse::decode(leak_pl).unwrap();
        assert_eq!(leak_resp.status, STATUS_INVALID_INPUT);
        assert!(!leak_resp.accepted);
        assert!(leak_resp.reject_reason.contains("ortho_leak_ppm"));

        // Fail-closed rejection when cosine_trust_bps < 2500 (sign-flip).
        let bad_cos = EvoCommitRequest {
            cosine_trust_bps: -5000,
            delta_sha256: [0x36; 32],
            ..ok_req
        };
        let cos_resp_frame = dispatch(Some(&svc), &bad_cos.to_frame()).unwrap();
        let (_, cos_pl) = decode_frame(&cos_resp_frame).unwrap();
        let cos_resp = EvoCommitResponse::decode(cos_pl).unwrap();
        assert_eq!(cos_resp.status, STATUS_INVALID_INPUT);
        assert!(!cos_resp.accepted);
        assert!(cos_resp.reject_reason.contains("cosine_trust_bps"));

        // Total receipts must remain 1 (none of the rejected commits leaked into ledger).
        assert_eq!(svc.status_snapshot().total_receipts, 1);
    }

    #[test]
    #[ignore]
    fn perf_bench_evo_commit_0x5c_roundtrip() {
        use std::hint::black_box;
        use std::time::Instant;

        let tmp = tempfile::tempdir().unwrap();
        let svc = SiAtHomeService::new(tmp.path().to_path_buf(), bc250_probe());

        let req = EvoCommitRequest {
            parent_epoch_id: 7,
            tensor_count: EVO_SUBSPACE_TENSOR_COUNT as u16,
            expert_diff_count: 0,
            ortho_leak_ppm: 3,
            cosine_trust_bps: 8500,
            aggregation_method: AggregationMethod::TrimmedMean.to_wire(),
            verified_tokens: 57,
            verified_rollouts_passed: 1,
            base_backbone_sha256: [0x11; 32],
            parent_delta_sha256: [0x22; 32],
            delta_sha256: [0x33; 32],
            verifier_receipt_hash: [0x44; 32],
            pq_attestation_hash: [0x55; 32],
            node_id: "bc250-evo-01".into(),
            wallet_address: VEC_OPEN_INFERENCE_WALLET.into(),
        };

        // Warmup (first submission writes 1 receipt; subsequent calls exercise the full in-memory
        // encode -> dispatch -> decode_frame -> EvoCommitRequest::decode -> canonical_commitment_digest
        // -> submit_receipt_direct -> PouiWorkReceipt::new_sealed -> replay guard -> EvoCommitResponse::to_frame -> decode path).
        let warm_frame = req.to_frame();
        let warm_resp = dispatch(Some(&svc), &warm_frame).expect("0x5C must dispatch");
        let (warm_op, warm_pl) = decode_frame(&warm_resp).unwrap();
        assert_eq!(warm_op, OP_EVO_COMMIT_RESP);
        let warm_dec = EvoCommitResponse::decode(warm_pl).unwrap();
        assert_eq!(warm_dec.status, STATUS_OK);

        let iters = 10_000usize;
        let t0 = Instant::now();
        for _ in 0..iters {
            let req_frame = black_box(&req).to_frame();
            let resp_frame = dispatch(Some(&svc), black_box(&req_frame)).expect("0x5C dispatch");
            let (op, pl) = decode_frame(&resp_frame).expect("decode resp frame");
            debug_assert_eq!(op, OP_EVO_COMMIT_RESP);
            let resp = EvoCommitResponse::decode(pl).expect("decode resp payload");
            black_box(resp);
        }
        let elapsed = t0.elapsed();
        let total_ms = elapsed.as_secs_f64() * 1_000.0;
        let us_per_frame = (elapsed.as_secs_f64() * 1_000_000.0) / (iters as f64);
        let frames_per_sec = (iters as f64) / elapsed.as_secs_f64();
        println!(
            "BENCH si_at_home_zap::0x5C_dispatch_roundtrip iters={iters}: total={total_ms:.3} ms ({frames_per_sec:.0} frames/s, {us_per_frame:.3} us/frame)"
        );

        // Pure wire codec + canonical commitment digest roundtrip (no service mutex/PouiWorkReceipt hex).
        let t1 = Instant::now();
        for _ in 0..iters {
            let req_frame = black_box(&req).to_frame();
            let (op, pl) = decode_frame(&req_frame).expect("decode req frame");
            debug_assert_eq!(op, OP_EVO_COMMIT_REQ);
            let dec_req = EvoCommitRequest::decode(pl).expect("decode req payload");
            let digest = canonical_commitment_digest(
                &dec_req.node_id,
                &dec_req.wallet_address,
                dec_req.parent_epoch_id,
                &dec_req.base_backbone_sha256,
                &dec_req.parent_delta_sha256,
                &dec_req.delta_sha256,
                usize::from(dec_req.tensor_count),
                dec_req.expert_diff_count,
                dec_req.ortho_leak_ppm,
                &dec_req.verifier_receipt_hash,
                &dec_req.pq_attestation_hash,
            );
            let resp_frame = EvoCommitResponse {
                status: STATUS_OK,
                accepted: true,
                contribution_digest: digest,
                receipt_digest: warm_dec.receipt_digest,
                reward_micro_units: warm_dec.reward_micro_units,
                reject_reason: String::new(),
            }
            .to_frame();
            let (rop, rpl) = decode_frame(&resp_frame).expect("decode resp frame");
            debug_assert_eq!(rop, OP_EVO_COMMIT_RESP);
            let dec_resp = EvoCommitResponse::decode(rpl).expect("decode resp payload");
            black_box(dec_resp);
        }
        let elapsed_wire = t1.elapsed();
        let wire_ms = elapsed_wire.as_secs_f64() * 1_000.0;
        let wire_us = (elapsed_wire.as_secs_f64() * 1_000_000.0) / (iters as f64);
        let wire_fps = (iters as f64) / elapsed_wire.as_secs_f64();
        println!(
            "BENCH si_at_home_zap::0x5C_wire_codec_roundtrip iters={iters}: total={wire_ms:.3} ms ({wire_fps:.0} frames/s, {wire_us:.3} us/frame)"
        );
    }
}
