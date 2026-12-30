# Canonical ZAP Binary KV Stream Wire Format

This document specifies the single canonical binary wire format used for snapshots,
backups, restores, and replication across all native ZAPDB implementations:

- **Go**: `lux.network/zapdb` (`backup.go`, `pb/types_zap.go`)
- **Rust**: `lux-rs/zapdb` (`src/zap_stream.rs`)
- **C++20**: `lux-cpp/zapdb` (`docs/zap_stream.hpp`)

All implementations run natively with zero FFI / CGo and interoperate byte-for-byte
over this wire format.

## 1. Stream Framing

A ZAP stream is a sequence of zero or more consecutive length-prefixed frames
terminated by clean EOF (0 bytes available before the next `frame_len`):

```text
Stream := Frame*
Frame  := [frame_len: u64le] [payload: u8[frame_len]]
```

- All integer fields are **unsigned little-endian**.
- An empty stream (0 bytes) represents an empty snapshot.
- Reading 1..7 bytes before EOF when expecting `frame_len`, or fewer than `frame_len`
  payload bytes, is a framing error (`UnexpectedEof`).
- Decoders MUST reject `frame_len < 12` (minimum `KVList` size) and MUST enforce a
  maximum frame size limit (default: **256 MiB**, exceeding Go's 100 MiB `flushThreshold`)
  before allocating the payload buffer.

## 2. `KVList` Payload

Each frame payload encodes one `KVList` (minimum 12 bytes):

```text
KVList := [count: u32le]
          ( [kv_size: u32le] [kv_bytes: u8[kv_size]] ) * count
          [alloc_ref: u64le]
```

- `count`: number of `KV` entries in this frame.
- Each entry is preceded by its exact encoded byte length `kv_size` (`>= 37`).
- `alloc_ref`: internal Go memory-allocator reference. Writers MUST emit `0`; readers
  accept any `u64` value and ignore it.
- Security guard: decoders SHOULD verify `count <= (remaining - 8) / (4 + 37)` prior
  to pre-allocating the entry vector to prevent OOM on malformed inputs.

## 3. `KV` Record

Each `KV` record has a minimum encoded size of **37 bytes**:

```text
KV := [key_len: u32le]       [key: u8[key_len]]
      [val_len: u32le]       [val: u8[val_len]]
      [user_meta_len: u32le] [user_meta: u8[user_meta_len]]
      [version: u64le]
      [expires_at: u64le]
      [meta_len: u32le]      [meta: u8[meta_len]]
      [stream_id: u32le]
      [stream_done: u8]
```

Total size: `37 + key_len + val_len + user_meta_len + meta_len` bytes.

### Field Semantics

| Field | Type | Semantics |
|---|---|---|
| `key` | `bytes` | Raw key bytes (arbitrary binary, may contain `0x00`). |
| `value` | `bytes` | Raw value bytes (may be empty). |
| `user_meta` | `bytes` | Optional user metadata (Go emits 1 byte `[user_meta]`; empty is treated as `0x00`). |
| `version` | `u64le` | MVCC commit timestamp. Use `>= 1` when exporting for Go `DB.Load` MVCC visibility. |
| `expires_at` | `u64le` | Optional Unix expiration time in seconds (`0` = never expires). |
| `meta` | `bytes` | Bitflags byte(s) in `meta[0]` (see below). |
| `stream_id` | `u32le` | Logical stream identifier (0 for single-stream backups). |
| `stream_done` | `u8` | `0` = normal record; non-zero (`1`) = end-of-stream marker. Readers MUST skip records with `stream_done != 0`. |

### `meta[0]` Bitflags

Matches Go `lux.network/zapdb/value.go`:

| Bit | Mask | Name | Meaning |
|---|---|---|---|
| 0 | `0x01` | `BIT_DELETE` | Tombstone: key is deleted. On restore, delete/skip key. |
| 1 | `0x02` | `BIT_VALUE_POINTER` | Go internal value-log pointer flag. |
| 2 | `0x04` | `BIT_DISCARD_EARLIER_VERSIONS` | Earlier MVCC versions can be discarded. |
| 3 | `0x08` | `BIT_MERGE_ENTRY` | Merge-operator entry. |
| 6 | `0x40` | `BIT_TXN` | Transaction entry (cleared by backup). |
| 7 | `0x80` | `BIT_FIN_TXN` | End-of-transaction marker (cleared by backup). |

## 4. Restore & MVCC Ordering Semantics

1. **Stream-done markers**: If `stream_done != 0`, ignore the record completely.
2. **Tombstones**: If `meta.len() > 0 && (meta[0] & 0x01) != 0`, delete `key` from the
   target store (do not insert `value`).
3. **Descending MVCC versions**: Go `DB.Backup` emits multiple historical versions of
   the same key consecutively in **descending** `version` order (newest first, oldest
   last). Non-MVCC engines (or single-version restore paths such as Rust/C++ keyspace
   loads) MUST track the last applied `(key, version)` and skip consecutive duplicate
   keys whose `version < last_version`, ensuring older versions never overwrite newer
   state while still allowing incremental streams with `version >= last_version` to
   apply normally.

## 5. Multi-Keyspace Convention (`<keyspace>\0<key>`)

For engines supporting multiple named keyspaces / column families (Rust `Database`,
C++ `Database`), a whole-database snapshot is represented on the same flat ZAP stream
by prefixing each key with its UTF-8 keyspace name and a single NUL (`0x00`) byte:

```text
namespaced_key := [keyspace_name: utf8 (1..=255 bytes, no 0x00)] [0x00] [raw_key: bytes]
```

Decoders split on the **first** `0x00` byte, so `raw_key` may contain arbitrary binary
data including embedded `0x00` bytes. Single-keyspace streams (`backup_keyspace_zap` /
`load_keyspace_zap`) use raw keys directly and interoperate 1:1 with Go `DB.Backup` /
`DB.Load`.

## 6. Cross-Language Golden Vector

The 425-byte stream below was generated by Go `lux.network/zapdb` `DB.Backup(w, 0)` on:

- Txn 1: `"alpha" => "hello-world"`, `"empty-val" => ""`,
  `[0x00, 0x01, 0xff, 0xfe] => [0xde, 0xad, 0xbe, 0xef, 0x00]`,
  `"utf8-🔑" => "value-🚀-日本語"`, `"multi-ver" => "v1-old"`,
  `"deleted-key" => "to-be-deleted"`
- Txn 2: `"multi-ver" => "v2-new"`, Delete `"deleted-key"`

```text
a1010000000000000700000030000000040000000001fffe05000000deadbeef
0001000000000100000000000000000000000000000001000000000100000000
3700000005000000616c7068610b00000068656c6c6f2d776f726c6401000000
000100000000000000000000000000000001000000000200000000320000000b
00000064656c657465642d6b6579000000000100000000020000000000000000
00000000000000010000000102000000003000000009000000656d7074792d76
616c000000000100000000010000000000000000000000000000000100000000
020000000036000000090000006d756c74692d7665720600000076322d6e6577
0100000000020000000000000000000000000000000100000000020000000036
000000090000006d756c74692d7665720600000076312d6f6c64010000000001
0000000000000000000000000000000100000000020000000044000000090000
00757466382df09f94911400000076616c75652df09f9a802de697a5e69cace8
aa9e010000000001000000000000000000000000000000010000000002000000
000000000000000000
```
