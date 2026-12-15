/* Copyright (C) 2026, Lux Industries Inc. & Hanzo AI Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Portable C99 reference VM plugin implementing hanzo_vm_abi_v1 (HIP-1484).
 * Compiles into a standalone shared library (.dylib / .so / .dll) with zero
 * external dependencies and is loaded identically by Go, Rust, and C++ hosts.
 */

#include <stdlib.h>
#include <string.h>
#include "../../include/hanzo_vm_abi_v1.h"

/* ── Minimal FIPS 202 SHA3-256 (rate = 136 bytes, domain suffix = 0x06) ── */

static const uint64_t kRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const int kRot[24] = {
    1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
   27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const int kPi[24] = {
   10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
   15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5], t;
    for (int r = 0; r < 24; ++r) {
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = kPi[i];
            bc[0] = st[j];
            st[j] = rotl64(t, kRot[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= kRC[r];
    }
}

typedef struct sha3_ctx {
    uint64_t st[25];
    uint8_t  buf[136];
    size_t   pos;
} sha3_ctx_t;

static void sha3_init(sha3_ctx_t *c) {
    memset(c, 0, sizeof(*c));
}

static void sha3_absorb_block(uint64_t st[25], const uint8_t b[136]) {
    for (int i = 0; i < 17; ++i) {
        uint64_t lane = 0;
        for (int k = 0; k < 8; ++k)
            lane |= ((uint64_t)b[i * 8 + k]) << (8 * k);
        st[i] ^= lane;
    }
    keccak_f1600(st);
}

static void sha3_update(sha3_ctx_t *c, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t take = 136 - c->pos;
        if (take > len) take = len;
        memcpy(c->buf + c->pos, data, take);
        c->pos += take;
        data += take;
        len -= take;
        if (c->pos == 136) {
            sha3_absorb_block(c->st, c->buf);
            c->pos = 0;
        }
    }
}

static void sha3_final(sha3_ctx_t *c, uint8_t out[32]) {
    memset(c->buf + c->pos, 0, 136 - c->pos);
    c->buf[c->pos] ^= 0x06u;
    c->buf[135]    ^= 0x80u;
    sha3_absorb_block(c->st, c->buf);
    for (int i = 0; i < 4; ++i) {
        uint64_t lane = c->st[i];
        for (int k = 0; k < 8; ++k)
            out[i * 8 + k] = (uint8_t)(lane >> (8 * k));
    }
}

/* ── Reference VM state ───────────────────────────────────────────────── */

typedef struct ref_kv_entry {
    uint8_t *key;
    uint32_t klen;
    uint8_t *val;
    uint32_t vlen;
} ref_kv_entry_t;

typedef struct ref_vm_ctx {
    uint64_t        evm_chain_id;
    uint64_t        block_height;
    uint8_t         last_root[32];
    ref_kv_entry_t *entries;
    size_t          count;
    size_t          cap;
} ref_vm_ctx_t;

static int cmp_bytes(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen) {
    uint32_t m = alen < blen ? alen : blen;
    int r = m ? memcmp(a, b, m) : 0;
    if (r != 0) return r;
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

static int ref_kv_put_local(ref_vm_ctx_t *vm, const uint8_t *k, uint32_t klen,
                            const uint8_t *v, uint32_t vlen) {
    for (size_t i = 0; i < vm->count; ++i) {
        if (cmp_bytes(vm->entries[i].key, vm->entries[i].klen, k, klen) == 0) {
            uint8_t *nv = vlen ? (uint8_t *)malloc(vlen) : NULL;
            if (vlen && !nv) return -1;
            if (vlen) memcpy(nv, v, vlen);
            free(vm->entries[i].val);
            vm->entries[i].val = nv;
            vm->entries[i].vlen = vlen;
            return 0;
        }
    }
    if (vm->count == vm->cap) {
        size_t ncap = vm->cap ? vm->cap * 2 : 16;
        ref_kv_entry_t *ne = (ref_kv_entry_t *)realloc(vm->entries, ncap * sizeof(ref_kv_entry_t));
        if (!ne) return -1;
        vm->entries = ne;
        vm->cap = ncap;
    }
    uint8_t *nk = klen ? (uint8_t *)malloc(klen) : NULL;
    uint8_t *nv = vlen ? (uint8_t *)malloc(vlen) : NULL;
    if ((klen && !nk) || (vlen && !nv)) {
        free(nk);
        free(nv);
        return -1;
    }
    if (klen) memcpy(nk, k, klen);
    if (vlen) memcpy(nv, v, vlen);
    /* Insert sorted in unsigned lexicographic byte order. */
    size_t idx = vm->count;
    while (idx > 0 && cmp_bytes(vm->entries[idx - 1].key, vm->entries[idx - 1].klen, k, klen) > 0) {
        vm->entries[idx] = vm->entries[idx - 1];
        --idx;
    }
    vm->entries[idx].key  = nk;
    vm->entries[idx].klen = klen;
    vm->entries[idx].val  = nv;
    vm->entries[idx].vlen = vlen;
    vm->count++;
    return 0;
}

static void ref_kv_clear(ref_vm_ctx_t *vm) {
    for (size_t i = 0; i < vm->count; ++i) {
        free(vm->entries[i].key);
        free(vm->entries[i].val);
    }
    vm->count = 0;
}

static void put_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)(v);
}

static uint32_t get_be32(const uint8_t in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8)  | ((uint32_t)in[3]);
}

static void put_be64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; ++i)
        out[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void compute_state_root(const ref_vm_ctx_t *vm, uint8_t out[32]) {
    static const char kDomain[] = "hanzo/vm-state-root/v1";
    sha3_ctx_t c;
    sha3_init(&c);
    sha3_update(&c, (const uint8_t *)kDomain, sizeof(kDomain)); /* includes NUL */
    uint8_t u64[8];
    put_be64(u64, vm->evm_chain_id);
    sha3_update(&c, u64, 8);
    uint8_t u32[4];
    put_be32(u32, (uint32_t)vm->count);
    sha3_update(&c, u32, 4);
    for (size_t i = 0; i < vm->count; ++i) {
        put_be32(u32, vm->entries[i].klen);
        sha3_update(&c, u32, 4);
        if (vm->entries[i].klen) sha3_update(&c, vm->entries[i].key, vm->entries[i].klen);
        put_be32(u32, vm->entries[i].vlen);
        sha3_update(&c, u32, 4);
        if (vm->entries[i].vlen) sha3_update(&c, vm->entries[i].val, vm->entries[i].vlen);
    }
    sha3_final(&c, out);
}

static int32_t make_resp(uint16_t opcode, uint64_t chain_id,
                         const uint8_t *payload, uint32_t plen,
                         hanzo_vm_buf_v1_t *resp_out) {
    uint32_t total = HANZO_VM_HEADER_SIZE + plen;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return HANZO_VM_ERR_BAD_FRAME;
    hanzo_vm_header_v1_t hdr;
    hdr.magic        = HANZO_VM_ABI_MAGIC;
    hdr.abi_version  = HANZO_VM_ABI_VERSION;
    hdr.opcode       = opcode;
    hdr.flags        = 0;
    hdr.evm_chain_id = chain_id;
    hdr.payload_len  = plen;
    hanzo_vm_encode_header_v1(&hdr, buf);
    if (plen && payload) memcpy(buf + HANZO_VM_HEADER_SIZE, payload, plen);
    resp_out->ptr = buf;
    resp_out->len = total;
    return HANZO_VM_OK;
}

static int32_t ref_vm_call(void *vm_ctx, const hanzo_vm_host_v1_t *host,
                           hanzo_vm_buf_v1_t req_envelope,
                           hanzo_vm_buf_v1_t *resp_envelope) {
    if (!vm_ctx || !resp_envelope) return HANZO_VM_ERR_BAD_FRAME;
    resp_envelope->ptr = NULL;
    resp_envelope->len = 0;

    hanzo_vm_header_v1_t hdr;
    int32_t rc = hanzo_vm_decode_header_v1(req_envelope.ptr, req_envelope.len, &hdr);
    if (rc != HANZO_VM_OK) return rc;

    ref_vm_ctx_t *vm = (ref_vm_ctx_t *)vm_ctx;
    if (hdr.evm_chain_id != vm->evm_chain_id) {
        return HANZO_VM_ERR_DOMAIN_MISMATCH;
    }

    const uint8_t *payload = req_envelope.ptr + HANZO_VM_HEADER_SIZE;
    uint32_t plen = hdr.payload_len;

    switch (hdr.opcode) {
    case HANZO_VM_OP_INIT: {
        compute_state_root(vm, vm->last_root);
        return make_resp(HANZO_VM_OP_INIT, vm->evm_chain_id, vm->last_root, 32, resp_envelope);
    }
    case HANZO_VM_OP_VERIFY_BLOCK: {
        if (plen == 0) return HANZO_VM_ERR_VERIFY_FAILED;
        uint8_t blk_key[12] = {'b', 'l', 'k', ':'};
        put_be64(blk_key + 4, vm->block_height + 1);
        uint8_t blk_hash[32];
        sha3_ctx_t c;
        sha3_init(&c);
        sha3_update(&c, payload, plen);
        sha3_final(&c, blk_hash);

        if (ref_kv_put_local(vm, blk_key, 12, blk_hash, 32) != 0) {
            return HANZO_VM_ERR_BAD_FRAME;
        }
        if (host && host->kv_put) {
            hanzo_vm_buf_v1_t kb = { blk_key, 12 };
            hanzo_vm_buf_v1_t vb = { blk_hash, 32 };
            int32_t hrc = host->kv_put(host->ctx, kb, vb);
            if (hrc != HANZO_VM_OK) return hrc;
        }
        vm->block_height++;
        compute_state_root(vm, vm->last_root);
        return make_resp(HANZO_VM_OP_VERIFY_BLOCK, vm->evm_chain_id, vm->last_root, 32, resp_envelope);
    }
    case HANZO_VM_OP_BUILD_BLOCK: {
        uint8_t built[40];
        put_be64(built, vm->block_height + 1);
        compute_state_root(vm, built + 8);
        return make_resp(HANZO_VM_OP_BUILD_BLOCK, vm->evm_chain_id, built, 40, resp_envelope);
    }
    case HANZO_VM_OP_STATE_ROOT: {
        compute_state_root(vm, vm->last_root);
        return make_resp(HANZO_VM_OP_STATE_ROOT, vm->evm_chain_id, vm->last_root, 32, resp_envelope);
    }
    case HANZO_VM_OP_SNAPSHOT_EXPORT: {
        size_t total = 4;
        for (size_t i = 0; i < vm->count; ++i) {
            total += 4 + vm->entries[i].klen + 4 + vm->entries[i].vlen;
        }
        uint8_t *snap = (uint8_t *)malloc(total);
        if (!snap) return HANZO_VM_ERR_BAD_FRAME;
        size_t pos = 0;
        put_be32(snap + pos, (uint32_t)vm->count);
        pos += 4;
        for (size_t i = 0; i < vm->count; ++i) {
            put_be32(snap + pos, vm->entries[i].klen);
            pos += 4;
            if (vm->entries[i].klen) {
                memcpy(snap + pos, vm->entries[i].key, vm->entries[i].klen);
                pos += vm->entries[i].klen;
            }
            put_be32(snap + pos, vm->entries[i].vlen);
            pos += 4;
            if (vm->entries[i].vlen) {
                memcpy(snap + pos, vm->entries[i].val, vm->entries[i].vlen);
                pos += vm->entries[i].vlen;
            }
        }
        int32_t out_rc = make_resp(HANZO_VM_OP_SNAPSHOT_EXPORT, vm->evm_chain_id,
                                   snap, (uint32_t)total, resp_envelope);
        free(snap);
        return out_rc;
    }
    case HANZO_VM_OP_SNAPSHOT_IMPORT: {
        if (plen < 4) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
        uint32_t count = get_be32(payload);
        size_t pos = 4;
        /* Validate full snapshot before mutating state. */
        const uint8_t *prev_k = NULL;
        uint32_t prev_kl = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (pos + 4 > plen) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
            uint32_t kl = get_be32(payload + pos);
            pos += 4;
            if (pos + kl + 4 > plen) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
            const uint8_t *kp = payload + pos;
            if (i > 0 && cmp_bytes(kp, kl, prev_k, prev_kl) <= 0) {
                return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
            }
            prev_k = kp;
            prev_kl = kl;
            pos += kl;
            uint32_t vl = get_be32(payload + pos);
            pos += 4;
            if (pos + vl > plen) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
            pos += vl;
        }
        if (pos != plen) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;

        ref_kv_clear(vm);
        pos = 4;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t kl = get_be32(payload + pos);
            pos += 4;
            const uint8_t *kp = payload + pos;
            pos += kl;
            uint32_t vl = get_be32(payload + pos);
            pos += 4;
            const uint8_t *vp = payload + pos;
            pos += vl;
            if (ref_kv_put_local(vm, kp, kl, vp, vl) != 0) {
                return HANZO_VM_ERR_BAD_FRAME;
            }
            if (host && host->kv_put) {
                hanzo_vm_buf_v1_t kb = { kp, kl };
                hanzo_vm_buf_v1_t vb = { vp, vl };
                host->kv_put(host->ctx, kb, vb);
            }
        }
        compute_state_root(vm, vm->last_root);
        return make_resp(HANZO_VM_OP_SNAPSHOT_IMPORT, vm->evm_chain_id, vm->last_root, 32, resp_envelope);
    }
    case HANZO_VM_OP_SHUTDOWN:
        return make_resp(HANZO_VM_OP_SHUTDOWN, vm->evm_chain_id, NULL, 0, resp_envelope);
    default:
        return HANZO_VM_ERR_INVALID_OPCODE;
    }
}

static void ref_vm_free_buf(void *vm_ctx, hanzo_vm_buf_v1_t buf) {
    (void)vm_ctx;
    free((void *)buf.ptr);
}

static void ref_vm_destroy(void *vm_ctx) {
    if (!vm_ctx) return;
    ref_vm_ctx_t *vm = (ref_vm_ctx_t *)vm_ctx;
    ref_kv_clear(vm);
    free(vm->entries);
    free(vm);
}

static const hanzo_vm_vtable_v1_t kRefVtable = {
    HANZO_VM_ABI_MAGIC,
    HANZO_VM_ABI_VERSION,
    ref_vm_call,
    ref_vm_free_buf,
    ref_vm_destroy
};

int32_t hanzo_vm_abi_v1_entry(const hanzo_vm_host_v1_t *host,
                              hanzo_vm_buf_v1_t init_envelope,
                              void **out_vm_ctx,
                              const hanzo_vm_vtable_v1_t **out_vtable) {
    if (!host || !out_vm_ctx || !out_vtable) return HANZO_VM_ERR_BAD_FRAME;
    if (host->abi_version != HANZO_VM_ABI_VERSION) return HANZO_VM_ERR_UNSUPPORTED_VER;

    hanzo_vm_header_v1_t hdr;
    int32_t rc = hanzo_vm_decode_header_v1(init_envelope.ptr, init_envelope.len, &hdr);
    if (rc != HANZO_VM_OK) return rc;
    if (hdr.opcode != HANZO_VM_OP_INIT) return HANZO_VM_ERR_INVALID_OPCODE;

    ref_vm_ctx_t *vm = (ref_vm_ctx_t *)calloc(1, sizeof(ref_vm_ctx_t));
    if (!vm) return HANZO_VM_ERR_BAD_FRAME;
    vm->evm_chain_id = hdr.evm_chain_id;
    compute_state_root(vm, vm->last_root);

    *out_vm_ctx = vm;
    *out_vtable = &kRefVtable;
    return HANZO_VM_OK;
}
