/* Copyright (C) 2026, Lux Industries Inc. & Hanzo AI Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Canonical C99 ABI header for hanzo_vm_abi_v1 (HIP-1484 / LP-0180 / ZIP-0821).
 *
 * Every native shared-library VM plugin (.so, .dylib, .dll) loaded by Go, Rust,
 * or C++ node hosts exports a single C99 symbol `hanzo_vm_abi_v1_entry`.
 * Input buffers are caller-owned; output buffers are callee-allocated and freed
 * via `vtable->free_buf`. Zero unwinding across FFI boundaries.
 */

#ifndef HANZO_VM_ABI_V1_H
#define HANZO_VM_ABI_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HANZO_VM_ABI_MAGIC                    0x48564D31u /* "HVM1" */
#define HANZO_VM_ABI_VERSION                  1u
#define HANZO_VM_HEADER_SIZE                  24u

/* Bit 0 selects canonical/strict deterministic verification mode.
 * Bit 31 (0x80000000) is the deterministic-only guard bit; bit 31 or any
 * unknown flag bit MUST return HANZO_VM_ERR_NON_DETERMINISTIC (16) without
 * mutating state.
 */
#define HANZO_VM_FLAG_CANONICAL_EXEC          0x00000001u
#define HANZO_VM_FLAGS_KNOWN_MASK             0x00000001u
#define HANZO_VM_FLAG_NON_DETERMINISTIC_GUARD 0x80000000u

/* Default per-block WASM instruction fuel limit (HIP-1484 Section 3.2). */
#define HANZO_VM_WASM_DEFAULT_MAX_FUEL        50000000ULL

typedef enum hanzo_vm_opcode_v1 {
    HANZO_VM_OP_INIT            = 1,
    HANZO_VM_OP_VERIFY_BLOCK    = 2,
    HANZO_VM_OP_BUILD_BLOCK     = 3,
    HANZO_VM_OP_STATE_ROOT      = 4,
    HANZO_VM_OP_SNAPSHOT_EXPORT = 5,
    HANZO_VM_OP_SNAPSHOT_IMPORT = 6,
    HANZO_VM_OP_SHUTDOWN        = 7
} hanzo_vm_opcode_v1_t;

typedef enum hanzo_vm_status_v1 {
    HANZO_VM_OK                    = 0,
    HANZO_VM_ERR_INVALID_MAGIC     = 1,
    HANZO_VM_ERR_UNSUPPORTED_VER   = 2,
    HANZO_VM_ERR_INVALID_OPCODE    = 3,
    HANZO_VM_ERR_BAD_FRAME         = 4,
    HANZO_VM_ERR_DOMAIN_MISMATCH   = 5,
    HANZO_VM_ERR_STATE_DIVERGENCE  = 6,
    HANZO_VM_ERR_VERIFY_FAILED     = 7,
    HANZO_VM_ERR_OUT_OF_FUEL       = 8,
    HANZO_VM_ERR_SNAPSHOT_CORRUPT  = 9,
    HANZO_VM_ERR_NON_DETERMINISTIC = 16
} hanzo_vm_status_v1_t;

typedef struct hanzo_vm_buf_v1 {
    const uint8_t *ptr;
    uint32_t       len;
} hanzo_vm_buf_v1_t;

typedef struct hanzo_vm_host_v1 {
    uint32_t abi_version;
    void    *ctx;
    int32_t (*kv_get)(void *ctx, hanzo_vm_buf_v1_t key, hanzo_vm_buf_v1_t *out);
    int32_t (*kv_put)(void *ctx, hanzo_vm_buf_v1_t key, hanzo_vm_buf_v1_t val);
    int32_t (*kv_del)(void *ctx, hanzo_vm_buf_v1_t key);
    int32_t (*emit_warp)(void *ctx, hanzo_vm_buf_v1_t payload);
    void    (*free_host_buf)(void *ctx, hanzo_vm_buf_v1_t buf);
} hanzo_vm_host_v1_t;

typedef struct hanzo_vm_vtable_v1 {
    uint32_t magic;
    uint32_t abi_version;
    int32_t (*call)(void *vm_ctx, const hanzo_vm_host_v1_t *host,
                    hanzo_vm_buf_v1_t req_envelope,
                    hanzo_vm_buf_v1_t *resp_envelope);
    void    (*free_buf)(void *vm_ctx, hanzo_vm_buf_v1_t buf);
    void    (*destroy)(void *vm_ctx);
} hanzo_vm_vtable_v1_t;

/* Decoded 24-byte big-endian HVM1 envelope header. */
typedef struct hanzo_vm_header_v1 {
    uint32_t magic;
    uint16_t abi_version;
    uint16_t opcode;
    uint32_t flags;
    uint64_t evm_chain_id;
    uint32_t payload_len;
} hanzo_vm_header_v1_t;

/* Canonical exported C99 symbol signature. */
typedef int32_t (*hanzo_vm_abi_v1_entry_fn)(
    const hanzo_vm_host_v1_t *host,
    hanzo_vm_buf_v1_t init_envelope,
    void **out_vm_ctx,
    const hanzo_vm_vtable_v1_t **out_vtable);

/* Canonical exported C99 symbol. */
int32_t hanzo_vm_abi_v1_entry(const hanzo_vm_host_v1_t *host,
                              hanzo_vm_buf_v1_t init_envelope,
                              void **out_vm_ctx,
                              const hanzo_vm_vtable_v1_t **out_vtable);

/* Inline big-endian header codec helpers (strictly portable C99). */
static inline void hanzo_vm_encode_header_v1(const hanzo_vm_header_v1_t *hdr,
                                             uint8_t out[HANZO_VM_HEADER_SIZE]) {
    out[0]  = (uint8_t)(hdr->magic >> 24);
    out[1]  = (uint8_t)(hdr->magic >> 16);
    out[2]  = (uint8_t)(hdr->magic >> 8);
    out[3]  = (uint8_t)(hdr->magic);
    out[4]  = (uint8_t)(hdr->abi_version >> 8);
    out[5]  = (uint8_t)(hdr->abi_version);
    out[6]  = (uint8_t)(hdr->opcode >> 8);
    out[7]  = (uint8_t)(hdr->opcode);
    out[8]  = (uint8_t)(hdr->flags >> 24);
    out[9]  = (uint8_t)(hdr->flags >> 16);
    out[10] = (uint8_t)(hdr->flags >> 8);
    out[11] = (uint8_t)(hdr->flags);
    out[12] = (uint8_t)(hdr->evm_chain_id >> 56);
    out[13] = (uint8_t)(hdr->evm_chain_id >> 48);
    out[14] = (uint8_t)(hdr->evm_chain_id >> 40);
    out[15] = (uint8_t)(hdr->evm_chain_id >> 32);
    out[16] = (uint8_t)(hdr->evm_chain_id >> 24);
    out[17] = (uint8_t)(hdr->evm_chain_id >> 16);
    out[18] = (uint8_t)(hdr->evm_chain_id >> 8);
    out[19] = (uint8_t)(hdr->evm_chain_id);
    out[20] = (uint8_t)(hdr->payload_len >> 24);
    out[21] = (uint8_t)(hdr->payload_len >> 16);
    out[22] = (uint8_t)(hdr->payload_len >> 8);
    out[23] = (uint8_t)(hdr->payload_len);
}

static inline int32_t hanzo_vm_decode_header_v1(const uint8_t *buf,
                                                uint32_t len,
                                                hanzo_vm_header_v1_t *out) {
    if (!buf || !out || len < HANZO_VM_HEADER_SIZE) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
    out->magic = ((uint32_t)buf[0] << 24) |
                 ((uint32_t)buf[1] << 16) |
                 ((uint32_t)buf[2] << 8)  |
                 ((uint32_t)buf[3]);
    out->abi_version = (uint16_t)(((uint16_t)buf[4] << 8) | (uint16_t)buf[5]);
    out->opcode      = (uint16_t)(((uint16_t)buf[6] << 8) | (uint16_t)buf[7]);
    out->flags = ((uint32_t)buf[8] << 24)  |
                 ((uint32_t)buf[9] << 16)  |
                 ((uint32_t)buf[10] << 8)  |
                 ((uint32_t)buf[11]);
    out->evm_chain_id = ((uint64_t)buf[12] << 56) |
                        ((uint64_t)buf[13] << 48) |
                        ((uint64_t)buf[14] << 40) |
                        ((uint64_t)buf[15] << 32) |
                        ((uint64_t)buf[16] << 24) |
                        ((uint64_t)buf[17] << 16) |
                        ((uint64_t)buf[18] << 8)  |
                        ((uint64_t)buf[19]);
    out->payload_len = ((uint32_t)buf[20] << 24) |
                       ((uint32_t)buf[21] << 16) |
                       ((uint32_t)buf[22] << 8)  |
                       ((uint32_t)buf[23]);

    if (out->magic != HANZO_VM_ABI_MAGIC) {
        return HANZO_VM_ERR_INVALID_MAGIC;
    }
    if (out->abi_version != HANZO_VM_ABI_VERSION) {
        return HANZO_VM_ERR_UNSUPPORTED_VER;
    }
    if (out->opcode < HANZO_VM_OP_INIT || out->opcode > HANZO_VM_OP_SHUTDOWN) {
        return HANZO_VM_ERR_INVALID_OPCODE;
    }
    if ((out->flags & ~HANZO_VM_FLAGS_KNOWN_MASK) != 0u) {
        return HANZO_VM_ERR_NON_DETERMINISTIC;
    }
    if ((uint64_t)HANZO_VM_HEADER_SIZE + (uint64_t)out->payload_len != (uint64_t)len) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
    return HANZO_VM_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* HANZO_VM_ABI_V1_H */
