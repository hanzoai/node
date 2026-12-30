# Offline HA interoperability gate

The ordinary Rust HA suite leaves three cross-project cases ignored. Run
`scripts/check-ha-interop.sh` in addition to the suite, as an unprivileged
Linux user on a host with Bash, GNU coreutils, Bubblewrap with unprivileged
user namespaces, and cached Go tooling and dependencies. The script
runs the real native KV server and ZAP module directly and through the
HA gateway, then the K3s Go bootstrap and KV/watch clients against Rust
servers. Certificates are generated for the test. No cluster is required.

Build a release libtest binary with
`cargo test --locked --offline --release -p hanzod --lib --no-run`.
Use the exact executable printed by Cargo, not a previously installed
daemon. Select only trusted artifacts matching the release under review.
Provide the following environment variables as absolute local paths.

| Variable | Input |
| --- | --- |
| HANZO_TEST_NODE_BIN | Newly built libtest executable |
| HANZO_TEST_KV_SERVER | KV server executable |
| HANZO_TEST_KV_MODULE | Matching native ZAP shared module |
| HANZO_TEST_KV_GATEWAY | KV HA gateway executable |
| HANZO_TEST_KV_LIB | Optional directory containing one musl loader and matching libraries |
| K3S_SOURCE | K3s checkout with go.mod, go.sum, pkg/cluster/bootstrapzap and pkg/datastore/quasarzap |

The initial rehearsal used K3s revision `31b6654` and Go 1.27.5. Use
a dedicated Go build cache (`GOCACHE`) for the test workspace. This is
the only writable host mount in the sandbox. Go module and toolchain
inputs are read-only, module downloads are disabled, and each service
uses private loopback in a new network namespace. Host configuration
and credentials are not needed. Do not run outside the sandbox if the
prerequisites are unavailable.

Require exit zero and all four PASS lines. Missing fixtures, failed
isolation, zero matches, skips, timeouts and failed assertions block
qualification. The 240-second limit assumes a prepared local Go cache.
This verifies wire behavior only. It does not authorize a restart,
a promotion, a voter change, or a change in VM ownership.
