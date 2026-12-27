# ZAPDB (Rust Edition)

**ZAPDB** for Rust — a log-structured, embeddable LSM-tree key-value storage engine forked from [Fjall 3](https://github.com/fjall-rs/fjall), maintained as part of the Lux & Hanzo storage stack alongside:

- **Rust**: [`github.com/lux-rs/zapdb`](https://github.com/lux-rs/zapdb) (this crate — forked from `fjall-rs/fjall` v3.1.13)
- **Go**: [`github.com/luxfi/zapdb`](https://github.com/luxfi/zapdb)
- **C++**: [`github.com/lux-cpp/zapdb`](https://github.com/lux-cpp/zapdb)

## Features

- Thread-safe `BTreeMap`-like API in safe, stable Rust
- LSM-tree storage (single-allocation blocks, prefix truncation, block hash indexes, partitioned filters)
- Range & prefix iteration with forward/reverse traversal and lazy value guards
- Multiple keyspaces with cross-keyspace atomic batches
- Built-in `LZ4` compression and 128-bit `XXH3` checksums
- Optional serializable snapshot isolation transactions (`TxDatabase`)
- Optional key-value separation for large blobs
- Automatic background flushes, compactions, and blob GC

## Usage

```toml
[dependencies]
zapdb = { git = "https://github.com/lux-rs/zapdb.git", tag = "v3.1.13" }
```

```rust
use zapdb::{Database, KeyspaceCreateOptions, PersistMode};

fn main() -> zapdb::Result<()> {
    let db = Database::builder("./data.zapdb").open()?;
    let items = db.keyspace("items", KeyspaceCreateOptions::default)?;

    items.insert("a", "hello")?;
    let bytes = items.get("a")?;
    items.remove("a")?;

    db.persist(PersistMode::SyncAll)
}
```

## Upstream Attribution & License

Forked from [`fjall-rs/fjall`](https://github.com/fjall-rs/fjall) (`3.1.13`). All original copyright notices and dual licensing are preserved:

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
