# Vendored dependencies

These are exact tagged snapshots used by `hanzo-chain` and `hanzod`. They are
vendored so CI does not need credentials for the private `lux-rs` GitHub repos.

- `lux-node` — Unified 9-chain multi-brand/multi-network runtime (`MultiNode` + `MultiMetrics`), PQHandshake V2 (0x02), TLS 1.3 exporter binding, LP-10603 PoP KAT & 9-env `NetworkRegistry`, commit `6b736d17d5d3315e5ac4fb2ed317e9bf477d5f8f`
- `lux-evm` — LP-10600 precompile parity (`mlkemConfig`, `xwingConfig`, legacy `aiMining` `computeWorkId`, PoAI v2, ML-DSA verify `0x012202`), commit `c5ba28f437a32b780290c39b760685febb7b4413`

Both are mirrored at the same tags on `git.hanzo.ai` under `lux-rs/`. Refresh
from the forge mirror, not from GitHub.
