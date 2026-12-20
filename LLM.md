# node

`hanzod` — the single unified Hanzo daemon and sole Desktop, Bot, and Team backend per machine (v0.4.0, HIP-0106 / HIP-1330 / HIP-1400). Rust. One binary.

`hanzod` (`daemon/`) owns `<data_local_dir>/hanzo/hanzod.zap.sock` (0600) and
`127.0.0.1:3690` as the sole local backend for Hanzo Desktop, Hanzo Bot, and Hanzo Team:
- Native Rust Dev runtime (`/v1/dev`, `dev-protocol` + `dev-core` + `dev-orchestrator` + WAL SQLite in `daemon/src/dev_native.rs`)
- Native Hanzo Bot backend (`/v1/bot`, crew presets, persistent bots, scheduled `hanzoai/tasks` runs, optional `hanzo-bot` gateway proxy)
- Native Hanzo Team backend (`/v1/team`, spaces, channels, human+bot threads, Kanban board tasks dispatched via `hanzoai/tasks`, optional `hanzo-team` transactor / Cloud sync)
- Native Hanzo Dō research subsystem (`/v1/research`, `hanzo-vm` microVM / workspace bounded execution + SHA-256 artifacts)
- Reactive `hanzoai/tasks` linked-machine worker (`/v1/hanzod/worker` in `daemon/src/tasks_worker.rs` — outbound SSE `/v1/workflow/events` + instant `Notify` busy-to-idle transitions + `ReleaseActivity` deferral across `dgx`, `evo`, and Desktop machines)
- Automated local/edge Kubernetes & unified Cloud orchestrator (`/v1/cluster` & `/v1/k3s` — `hanzo-vm` k3s, native `k3s`, `hanzo-cloud`, and `tasksd`)
- Local inference (`/v1/engine` + `/v1/engine/catalog`), outbound WebTransport/ZAP relay (`link.rs`), machine identity (`hanzo-identity`), mobile/iOS staticlib C-ABI (`hanzod_ffi`), and opt-in blockchain validator (`/v1/chain` — embedded directly with `--features embedded-chain` via `HANZOD_MODE=chain` self-exec, or via `chain/steward`). `zap/` is the ZAP-HTTP codec both `hanzod` and its clients use.

## What this repository is

A validator on this network, and the Hanzo chain it serves.

The host it runs on is a dependency, at a tag. That host is where identity, the
post-quantum handshake, the validator mesh, the block engine, the interpreter
and the JSON-RPC server live. Every node on the network — whatever language it
is written in — runs the same host, because two nodes that disagree about what
a block means are two networks.

What this repository holds is what is Hanzo's: the networks and their numbers,
the genesis each starts from, the name this node answers under, the data
directory, the ports, and the command line. Nothing here re-implements anything
the host already states.

## Layout

    src/main.rs        Hanzo's spec — name, client, three networks — and one call
    genesis/*.json     one chain genesis per network

Everything else — flags, keys, committee, mesh, the chain on disk, catch-up and
JSON-RPC — is `lux_node::run`. The chain answers at `/v1/chain/hanzo` and
`/v1/chain/hanzo/rpc`; the C-Chain name belongs to Lux alone.

## Network ID vs EVM Chain ID (distinct concepts)

A validator joins a **NETWORK** (`networkId` / `Network::id`, validator P2P greeting).
A transaction is signed against an **EVM CHAIN** (`chainId` / `Network::chain`, EIP-155).
They are separate concepts and separate fields. For Hanzo's sovereign L1 chains,
both fields carry the same numeric identifier (owner, 2026-12-12):

    network id (P2P/consensus)   36963 mainnet   36962 testnet   36964 devnet
    EVM chain id (EIP-155)       36963 mainnet   36962 testnet   36964 devnet

The chain ids are LP-018's canonical map for this brand. Do **not** import this
sovereign-chain coincidence into Lux primary network IDs (`1` mainnet, `2`
testnet, `3` local, `1337` localnet), where network ID and EVM chain ID remain
numerically distinct.

## Genesis

`chain/genesis/build.py` builds `testnet.json` and `devnet.json` from
`chain/genesis/inputs/` and writes `ACCOUNTING.md` and `accounting.json`;
`build.py --check` fails when a committed genesis differs from a rebuild. AI is a
fair launch: a 1T hard cap, all of it mined through PoAI, no premine. Genesis
carries the governance predeploys (luxfi/standard poai-params) at zero AI, the
historic replay ledger (`inputs/replay/`: user claims + Hanzo provider share,
mined supply, checked against the ledger's SHA256SUMS), and on testnet/devnet one
TEST-ONLY faucet line. Testnet/devnet carry the replay as a rehearsal at keyless
placeholder addresses. The genesis is compiled in: a `--genesis` file must be
byte-for-byte the network's own block zero, so a new genesis is a new release.
Mainnet waits for the claim contract, the KMS-held provider address and the Rust
PoAI release; `mainnet.json` is unchanged until then.

The SDK's default ports are 9650 (RPC) and 9651 (mesh); a deployment passes
`--rpc` and `--mesh`. The data directory is `~/.hanzod`.

## The rule comes from the standard

The consensus package named in `Cargo.toml` is what decides anything. The proof
of possession a validator publishes, the admission rule a committee is built by,
and the thresholds a certificate is measured against are read from it, so what
this node calls a quorum is what every other implementation calls one. Nothing
here restates a threshold.

A certificate needs a supermajority of the SEATS, strictly more than two thirds:
three of four, four of five, five of seven. And it needs at least four seats at
all — below that the fault budget is zero and one compromised key forges it. The
standard refuses it by name:

    proposing: no certificate: Cert(MinCommittee { n: 2, need: 4 })

## A validator is named by its key

Two keys, because they answer two questions. ML-DSA-65 is WHO: it names the
validator and is proved on every link. BLS12-381 is WHAT IT SAID: it signs votes
and is what a certificate aggregates. Both are made on first use and kept `0600`.

A published line is the ML-DSA identity, the BLS key, and the proof of
possession — 1952, 48 and 96 bytes. No name, because there is nothing on the
line to lie about: the name is derived from the identity, and the proof binds
the voting key to it.

Nothing is derived from a shared seed. A network brought up by handing every
node one seed is one validator wearing several hats.

## The name this node answers to

`web3_clientVersion` and every version surface name this node — `hanzod/v…` —
and the chain is served under `hanzo`. Execution is the SDK's, untouched.

## What is refused

Refusal is the interesting half. Every one of these has a test or a run.

- A network name that is not one of the three. Never a default.
- A genesis whose chain is not this network's chain.
- A genesis that names a network, when that is not this network. A chain
  document carried inside another network's genesis belongs to that network.
- A field that is present and unreadable — a quoted chain id, a negative one.
  Never a zero.
- A committee file with one bad line, refused whole (`PopInvalid`), so the node
  never runs against a set missing a member it believes is there.
- A validator that is not in the committee it was handed.
- `--rpc` and `--mesh` on one address.
- A `--chain` that is not exactly 32 bytes of hexadecimal.

## Bringing a network up

A committee is the list of what its validators published, so it takes two steps
and nothing can publish before the file exists:

    for n in 0 1 2 3 4; do hanzod --data n$n --publish >> committee.txt; done
    hanzod --network devnet --data n0 --committee committee.txt --peers <addresses>

`--peers` is positions, not names: the names are fixed by the committee file and
the handshake proves them, so an address belonging to someone else is refused
rather than believed. The mesh is not the quorum — `peers` reports who was
reached and the rule already says how many are enough.

## Proof-of-AI attestor (`attestor/`)

Receipts to settlement, off mainnet. Spec: HIP-1483; emission rules: HIP-0001
and HIP-1479 (this adds none).

- `attestor/receipt` is the wire (version 3): Compute (node-signed) and Usage
  (cloud-signed) statements, fixed-width, domain-separated, plus the Merkle root
  and proofs. Signatures are ML-DSA-65 (FIPS 204) in the A-chain's cert-set lane
  (the one `emit.go` and AIVM use): a set is entries of `[2]index | signature(3309)`,
  indices strictly increasing into a pinned key list, signed over
  `warp.MLDSASigningBytes(sha256(domain | 0 | body))`, deterministic, empty
  context. A Compute carries the node's 1952-byte key and is a set at index 0 of
  that one key (`NodeID` = hash of the key); a Usage is a set over the pinned
  issuer keys (`ATTESTOR_USAGE_ISSUER`, comma-separated hex keys, and
  `ATTESTOR_USAGE_QUORUM`, default 1). A trailing byte, a repeated pinned key or
  a signer counted twice refuses the set. No classical signature is linked in
  (`TestNoClassicalSignatures`). Any signer in any language matches
  `receipt/testdata/vectors.json` (regenerate with `UPDATE_VECTORS=1`).
- The one classical key left is `ATTESTOR_SUBMIT_KEY` (`submit.go`): a secp256k1
  key that signs the EIP-1559 transaction carrying a mint. It pays gas and holds
  no authority (the record is signed by the pinned ML-DSA attesters). It moves to
  the chain's native ML-DSA-65 transaction (type 0x50, `vendor/lux-evm/src/pq_tx.rs`
  on main; this branch predates it) once the attestor has a Go signer for that
  encoding. luxfi/geth's `MLDSATx` is type 0x42 with another layout, so it is not
  that signer.
- A claim exists only where both statements verify and agree (`policy.go`). The
  verifier trusts its network, the pinned usage issuer keys and their quorum, and the operator
  registry; it trusts nothing the submitter adds. `claimId` is the node and the
  workload, so a fresh nonce does not make a second claim.
- Epochs close in order, once (`ledger.go`). Each close yields a commitment
  (counts, totals, Merkle root over verified pairs, digest of the previous
  commitment). Underpaid claims earn nothing and stay in the commitment.
- Nothing is accepted that is not kept (`sink.go`): a journal and/or Datastore
  (`poai_receipt`, `poai_epoch`, `poai_mint`; the password comes from a file).
- Settlement asks the chain's own spent set (`claimed`) before and after every
  send, so a replayed or lost-receipt settlement is recorded, never repeated.
- `attestor audit` re-derives a stored history and exits non-zero on any
  disagreement (tampered or repeated evidence, edited commitment, settlement
  that the rules do not give, claim the chain has not spent).
- It refuses to run for network 36963. Mainnet settlement is the A-chain's.
- Not built: the engine and cloud emitters (the Go signers in `receipt` are
  what they call), an on-chain anchor of the commitment digest, a quality score.

## Building

    cargo build --release
    cargo test --release

Both clean, no warnings.

## Conventions

- Copyright is Hanzo AI, Inc.; new files carry `SPDX-License-Identifier:
  BSD-3-Clause-Eco`. Upstream attribution lives in `NOTICE`.
- The word for another network's brand does not appear in prose, help text, log
  lines, or anything a person reads. The dependency lines in `Cargo.toml` and
  the attribution in `NOTICE` name the packages this depends on, which is the
  dependency and not a brand surface.
- No path dependencies and no vendored copies: the host resolves to a tag.
- `LLM.md` is the one document file. `CLAUDE.md`, `AGENTS.md` and `GEMINI.md`
  are gitignored symlinks to it.

## GPU queue worker (`hanzod worker`)

One queue: the `gpu-jobs` namespace of the cloud workflow engine. The embedded worker serves
`gpu:<id>`, `hanzod:<host>`, `gpu-jobs`; `hanzod worker` is the same `TasksWorker` in queue-only
mode and serves only `queue:<host>` and `queue:any` (each with `.high` / `.low` tiers), so the two
never contend. Submit with `hanzod queue submit --target dgx --priority high --backend NVFP4
--memory-gb N --disk-gb N --timeout S -- CMD`; `hanzod queue ls|get|cancel`; `hanzod admit` exits 1
when a caller must wait. A queue job must declare an integer `memory_gb`. NVFP4 is advertised only
on sm_100+ devices. Starting it never restarts hanzod.

Run it as a dedicated unprivileged user (e.g. `hanzo-jobs`), outside systemd, niced, with:
- no IAM tokens, keys or access to the operator's home; models mounted read-only by group;
  outputs in its own directory;
- its own `HANZO_DATA_DIR` and `$HANZO_DATA_DIR/hanzod.json` `tasks_worker`:
  `min_free_memory_gb` (24 on shared hosts), `min_free_disk_gb`, `max_job_memory_gb`, `tiers`,
  `gpu_lock_path` (the same file the embedded worker uses; `~/.hanzo/research/controller/gpu.lock`
  by default), and `HANZO_STORAGE_MIN_FREE_PCT=0` with `HANZO_STORAGE_MIN_FREE_GIB=N` for an absolute floor;
- `HANZO_RESEARCH_ALLOW_WORKSPACE=1` (jobs run on the host: GPU jobs need it) and `HANZO_WORKER_ID` unset.
The worker holds the GPU lock for the length of each job; the embedded worker defers while it is held.
