# hanzo-kv

Unified multi-tenant KV wire protocol (`0x60`–`0x6F`), `0x84` PubSub `StreamFrame` definitions, fail-closed tenant keyspace isolation (`kv/<org>/<project>/<key>`), and RESP2/RESP3 framing shared by `hanzod` (embedded ZapDB KV) and the standalone `hanzo-kv` server binary.

## Guarantees

- **Strict tenant isolation**: Every key resolves strictly under `kv/<org>/<project>/<key>`. Empty org/project segments, NUL bytes, path separators in tenant identifiers, and `..` traversal segments are rejected fail-closed.
- **Canonical ZAP opcodes**: `0x60` (`GET`) through `0x6C` (`PUBSUB`) plus `0x84` (`MSG_TYPE_STREAM_FRAME`), matching `hanzod` (`:9999`) and `hanzoai/gateway` wire layouts.
- **Zero C/FFI dependencies**: Pure Rust.
