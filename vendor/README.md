# Vendored dependencies

These are exact tagged snapshots used by `hanzo-chain` and `hanzod`. They are
vendored so CI does not need credentials for the private `lux-rs` GitHub repos.

- `lux-node` — v0.2.12 + LP-10603 PoP KAT & 9-env `NetworkRegistry`, commit `b53fe3b72be61eb32a4afe438130545c8407f153`
- `lux-evm` — v0.1.13 (PoAI v2 + ML-DSA verify `0x012202` + precompile v0.19.35), commit `3515b4ed84428c15b7b667f0dd874fad94d38495`

Both are mirrored at the same tags on `git.hanzo.ai` under `lux-rs/`. Refresh
from the forge mirror, not from GitHub.
