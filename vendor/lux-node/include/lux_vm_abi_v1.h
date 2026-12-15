/* Copyright (C) 2026, Lux Industries Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Lux namespace alias header for the joint LP-0180 / HIP-1484 / ZIP-0821
 * versioned VM C99 ABI (`hanzo_vm_abi_v1`).
 */

#ifndef LUX_VM_ABI_V1_H
#define LUX_VM_ABI_V1_H

#include "hanzo_vm_abi_v1.h"

#define LUX_VM_ABI_MAGIC                    HANZO_VM_ABI_MAGIC
#define LUX_VM_ABI_VERSION                  HANZO_VM_ABI_VERSION
#define LUX_VM_HEADER_SIZE                  HANZO_VM_HEADER_SIZE
#define LUX_VM_FLAG_CANONICAL_EXEC          HANZO_VM_FLAG_CANONICAL_EXEC
#define LUX_VM_FLAGS_KNOWN_MASK             HANZO_VM_FLAGS_KNOWN_MASK
#define LUX_VM_FLAG_NON_DETERMINISTIC_GUARD HANZO_VM_FLAG_NON_DETERMINISTIC_GUARD
#define LUX_VM_WASM_DEFAULT_MAX_FUEL        HANZO_VM_WASM_DEFAULT_MAX_FUEL

typedef hanzo_vm_opcode_v1_t     lux_vm_opcode_v1_t;
typedef hanzo_vm_status_v1_t     lux_vm_status_v1_t;
typedef hanzo_vm_buf_v1_t        lux_vm_buf_v1_t;
typedef hanzo_vm_host_v1_t       lux_vm_host_v1_t;
typedef hanzo_vm_vtable_v1_t     lux_vm_vtable_v1_t;
typedef hanzo_vm_header_v1_t     lux_vm_header_v1_t;
typedef hanzo_vm_abi_v1_entry_fn lux_vm_abi_v1_entry_fn;

#define lux_vm_encode_header_v1 hanzo_vm_encode_header_v1
#define lux_vm_decode_header_v1 hanzo_vm_decode_header_v1

#endif /* LUX_VM_ABI_V1_H */
