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
- Local inference (`/v1/engine` + `/v1/engine/catalog`), outbound WebTransport/ZAP relay (`link.rs`), machine identity (`hanzo-identity`), mobile/iOS staticlib C-ABI (`hanzod_ffi`), and embedded blockchain validator (`/v1/chain` — compiled directly into `hanzod` via `hanzo-chain` / `lux-node`). `zap/` is the ZAP-HTTP codec both `hanzod` and its clients use.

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

## Two numbers, not one

A validator joins a NETWORK. A transaction is signed against a CHAIN. They are
different numbers and collapsing them is how a wallet and a validator come to
disagree about what they are on — visible only after something has been signed
for the wrong thing.

    network id    1 mainnet     2 testnet     3 devnet
    chain id      36963         36962         36964

The chain ids are LP-018's canonical map for this brand. The network ids are the
network whose validator set carries the chain: an operator running `hanzod`
holds a seat in that set and serves this chain on it.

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

One queue: the `gpu-jobs` namespace of the cloud workflow engine. A machine is addressed by the
device id the cloud registry issued it when it linked (`dev_` + 32 hex, kept as `device.id` in
`hanzod.json`), never by what it is called: names are display only. The embedded worker serves
`queue:<id>`, `queue:any`, `gpu:<id>`, `hanzod:<id>`, `gpu-jobs`; `hanzod worker` is the same
`TasksWorker` in queue-only mode and serves only `queue:<id>` and `queue:any` (P1-P4), so the two
never contend. A host that is not linked serves the shared lanes only. A claim is made under the
device id (its name until the host is linked), which is how cloud holds a machine under an exclusive
reservation off the shared lanes. Submit with
`hanzod queue submit --target dev_... --class p1 --backend NVFP4
--cpus N --memory-gb N --disk-gb N --timeout S -- CMD`; `hanzod queue ls|get|cancel`; `hanzod admit` exits 1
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
The worker holds the GPU lock for the length of each GPU job; the embedded worker defers while it is held.

## Research run ids (`POST /v1/research/runs`)

A run's `id` is the key of its request. A retry of a request is that request's run and a different request
never holds the id (`daemon/src/research/replay.rs`).

Derivation. A request with no id is a new run: `run_<nanos>_<pid>_<seq>` (clock, process and counter differ
across restarts, processes on one database and calls). The task worker names a claim
`task_<workflow>` (attempt 1, execution id equal to workflow id) or
`attempt_<sha256(workflow, execution)>_<attempt>`; one attempt redelivered keeps its id, another attempt or
workflow has another. Any other id comes from the caller.

Binding. The row that holds an id records the caller (`owner`), a digest of the request (`request`: command,
benchmark, split, system, workspace, sandbox, hypothesis/candidate/study ids, artifact paths, compute budget,
questions, sync settings, scientist) and the runtime. `reserve_run` takes an id with one insert that reads the
holder back when the id is taken, so of any number of concurrent requests for one id exactly one reserves it.
The runtime policy is checked first. A request whose owner, digest and runtime equal the holder's is a retry:
it is given the stored run, nothing executes, `research.replay` is written to the ledger. Anything else is 409
and writes nothing, and so is a retry of a run still `running` (the 409 names the run). Rows from before
`owner` existed are nobody's retry.

Upload once. With `sync_cloud` a finished run is saved with the bytes it will upload (`research_pending`,
one store for the worker's delivery key and for any retried id) before any network I/O, and the rows go when
`cloud_synced` is saved. A retry of a run that did not upload sends those bytes once; bytes that do not match
the run's artifacts are refused (`InvalidData`) and nothing is sent.

Orphans. A `running` row is saved as `faulted` with error `interrupted` when its request is cancelled or
returns early (the command goes with it), and a `running` row older than the longest run the existing
`max_compute_seconds` clamp allows plus an hour is turned the same way when a process first opens the
database (`research.sweep` in the ledger). Nothing here limits a run's steps, time, cost or tokens.

## Claim gates

The worker claims nothing while storage admission (I/O PSI or free space), a headroom floor, or an active dev
or research run holds it; `GET /v1/node/worker` reports `busy_reason`. A claimed job that does not declare
`required_backend: CPU` or `cpu_only` is GPU work: it is released and offered again while utilisation is above
`max_gpu_util_pct` or the GPU lock is held, and it holds the lock while it runs. A CPU job does neither.
`hanzo-research jobs list|get` adds `waiting_on` to a scheduled job from its machine's `busy_reason`, status and
backends (python-sdk `pkg/hanzo-research`).

## Schedulable capacity (`/v1/node/capacity`)

`node.capacity` in `hanzod.json` (`daemon/src/capacity.rs`) says how much of the machine the
schedulers may use: `{"gpu": bool, "cpus": N, "memory_gib": N, "windows": [{"days":
"mon-fri"|"sat,sun"|"daily"|"fri-mon", "from": "22:00", "to": "07:00", "gpu"|"cpus"|"memory_gib"}]}`.
Absent fields are the physical value; the first window active in local time overrides the base field
by field; a window whose `to` is not after `from` crosses midnight and belongs to its start day.
`GET` returns `{physical, policy, effective, active_window}`; `PUT` replaces the policy (strict JSON,
400 on unknown fields or bad windows). Effective capacity is what the mesh card (`cpus`, `gpus`,
`memory_bytes`, plus `physical`) and fleet registration advertise. The task worker releases GPU jobs
(`required_backend` other than CPU) while a GPU the machine has is offline, releases jobs whose
declared `cpus`/`memory_gb` exceed the allowance, stops watching the GPU lock and utilisation, and
pins job processes to the first N allowed CPUs (Linux). The managed engine is stopped and not started
while the policy has `gpu: false`; memory admission (engine budget and job reservations) takes
`memory_gib` as its ceiling. Running jobs finish when a window closes. The tray's Capacity menu
toggles the base `gpu`.

## This host on the device registry (`/v1/devices`)

`daemon/src/machine.rs` + `sync.rs`. hanzod links at `POST /v1/devices` with the CLI's Ed25519 key
(`<config>/hanzo/source-key.ed25519`), so the daemon and the CLI are one device row. The answered id
is kept in `hanzod.json` as `device.id` beside `device.key`, the hex SHA-256 of the public key that
linked it. An id is used, and named on the mesh card as `device_id`, only while the key on disk has
that fingerprint; a replaced key links again first. A 404 or 410 from the link or the beat clears
both fields and the card; a 410 also stops the beats until restart. A kept id whose beat answers 404
(row deleted while down, another owner or org signed in) links and beats again in the same
heartbeat; only a 404/405/501 from the link route itself backs off for the hour.

Every writer of `hanzod.json` (engine, mesh peers, tasks worker, device link) goes through
`engine::persist_at`: one in-process lock, a unique temporary created with the file's mode (`0600`
when new) before any byte is written, then a rename. A file that exists but does not parse is never
replaced.

The card's `device_id` is display only. The card's auth tag covers node_id, mesh_addr, seq and
timestamp, not this field, so a peer can claim any id: never join, authorize or route on it. The
registry's own records (signed heartbeats) are the trust path.

The signed heartbeat (`/v1/devices/{id}/heartbeat`) reports the engine as one `local_ai` provider
(`hanzod` / `hanzod-engine`) with the ids `GET /v1/ai/models` lists, loaded first, drafters
excluded, at most 128 ids of 1–128 bytes, as the cloud's `SourceProvider` accepts. The provider is
`ready` when a model is loaded, a runtime is serving, or the engine is up or set to autostart;
otherwise `limited`. If the model list takes longer than 3 s the provider is `limited` with none.
A `ready` provider on a desktop that advertises a zap makes the host a dispatch target: its owner
can send work to it, and so can teammates when the device's share scope is team or org. A fleet
`node` (app token) advertises no zap and is never dispatched to.

## Quorum member durability (`daemon/src/ha/cluster.rs`, `hardstate.rs`)

A member acknowledges nothing it has not first made durable.

- **Term and vote.** `quasar.state` in the data dir holds the highest term the member has joined and the
  writer it follows in that term (magic, term, vote, CRC32). `hardstate::save` writes a temporary file,
  fsyncs it, renames it over the old one and fsyncs the directory. `follow` (appends, pushed snapshots,
  BFT votes and certified commits) and `claim_term` (a writer's own term) write it before the term or the
  vote is visible and before any reply leaves. A write that fails is refused and changes nothing. Both
  run under `promise_mu`, so read, decide, write and install are one step.
- **The vote moves at an equal term.** Terms are partitioned by member (`next_term`), so two writers never
  share one; a replica that kept the vote of the writer that lost would refuse the writer that won. What
  keeps two writers from both committing a revision is the replica's log (`conflicts_with_log`) and the
  `inflight` claim, not the vote.
- **A term heard is a hint, a term followed is a promise.** Heartbeat and reply terms raise the in-memory
  term (`learn_locked`) and are not written. A peer term more than `MAX_TERM_STEP` above the member's own
  is neither followed, learned nor counted toward the next claim.
- **A record never outranks its frame.** An append, a pushed snapshot, a certified commit, a BFT vote request
  and a pulled log are refused when any record carries a term above the frame's own (catch-up batches carry
  earlier terms, never later ones). `MvccStore` refuses any record or snapshot above `MAX_TERM`, and a log
  that already holds one starts the member at the highest in-range term it holds, not at the ceiling.
  `hardstate::load` treats a state file above `MAX_TERM` as damaged. `next_term` saturates; `claim_term`
  refuses what it returns when it is past the ceiling.
- **Only configured members are heard.** Heartbeats, heartbeat answers, append and vote writers and commit
  writers must name a member of `peers` other than this node; anything else is dropped before it changes
  liveness, the writer, a term or the log. A member's address is the configured one, never the frame's. The
  forwarded-write, sync, read-index and snapshot-push frames carry no sender: until the peer link
  authenticates its endpoints (mTLS on `:2380`), reaching the port is what admits them.
- **Start.** The file is read back. No file (a data dir from before terms were persisted) means the term is
  the highest the store has seen (store term, last entry term, BFT persisted term) with no vote; the file
  is written then. A file behind the log yields to the log and drops the vote. A file that does not
  verify stops the member opening; it is never read as an older state.
- **Snapshots never lower a member.** `MvccStore::install_snapshot` refuses, under the commit lock, a
  snapshot below its own revision (`Ok(false)`); pushed and pulled snapshots both go through it. A pulled
  snapshot at exactly the member's revision replaces its tail, so it is installed only while the log still
  ends the way it did when the pull was decided (`install_pulled_snapshot`).
- **A snapshot install is one write.** `ZapdbWal::install_snapshot` removes the keys the snapshot does not
  carry and writes the ones it does in a single journaled batch with the meta: a crash leaves the previous
  store or the snapshot, never a mix.
- **A pull asks from one revision back.** The entry the member holds at its own tip comes back with the
  rest; a peer whose entry differs (`conflicts_with_log`) is not stacked on, the peer's snapshot is
  requested instead.
- **Clustered members always fsync** (`sync_writes` is forced on when `is_clustered()`).
- **A write is sent once.** `ZapTransport::call` repeats idempotent frames (heartbeat, append, sync,
  read index). A forwarded client write uses `call_once`: a request that never left the node is retried by
  the caller; one that was written is `BackendError::OutcomeUnknown` ("quasar: commit outcome unknown",
  wire code 6, `ZCONNECTIONLOSS` for keeper clients). The writer returns `NoLeader` only when no replica
  applied the records; once any replica answered or may have applied them, and after a quorum when the
  local commit fails, it returns `OutcomeUnknown`. Callers treat it as neither applied nor rejected.
- **No lock across a peer.** `sync_mu` guards applying to the store and is never held over a call to
  another node; pulls coalesce on `pull_mu`. A silent peer stalls its own pull and nothing else.
- **`inflight` is a guard** (`InflightClaim`): it clears when the write ends however it ends, including
  when its future is dropped.
- **A failed write is not repeated under its term.** After any replicate that fails or is unknown the writer
  forgets its synced term; the next write probes, catches up from the best peer and claims a new term, so a
  revision is never written again under a term in which a replica may already hold a different entry.
- **A member whose storage failed stands down.** A failed write of the term file, the BFT term or the log
  (`MvccStore::fault`) takes the member out of service: it sends no heartbeat, answers no peer frame as a
  member (a forwarded write is handed back as no leader), reports no quorum and no writer, and refuses reads
  and writes; the lowest live id among the others becomes the writer. Two kinds of fault differ in how they
  end (`hardstate::fault_of`). A disk out of room (`ENOSPC`, `EDQUOT`), or a log database that stopped
  itself after a failed write, is `Fault::Full`: the heartbeat loop calls `recover` each tick, which writes a
  mebibyte probe file, reopens the log, rebuilds the index from it exactly as a restart would, and clears
  the stand-down only if the reopened log holds every entry the member acknowledged (revision at or above
  its own, same last term); otherwise the store is broken. A majority out of room rejoins with no restart
  once space frees. Every other refusal (`EIO`, a corrupt log, a panic under the commit lock, a failed
  BFT journal) is `Fault::Broken` and ends only with a restart. A `Broken` fault is never downgraded.
- **A key the log database cannot hold never reaches it.** Keys are 1 to 65535 bytes (`store::key_fits`).
  The writer refuses another key at `prepare_*`; every inbound append, snapshot push, BFT vote request,
  certified commit and pulled sync is checked before the term is promised and before the commit lock is
  taken; `commit_records` and `install_snapshot` check again before the lock; the log database's own
  entry points return an error rather than reach its assertion. A panic under the commit lock poisons it,
  which marks the store `Broken` and stands the member down.
- **A batch is acknowledged only at the revision it was prepared on.** `commit_own` takes `sync_mu` and
  commits the writer's own batch only while the store still ends at the revision the batch was prepared on.
  A rival append that passed its claim check first finishes under `sync_mu`; the writer then holds that
  entry at those revisions and answers `NoLeader` (nothing applied, retry) rather than acknowledging two
  writers for one revision. This holds for the CFT and BFT paths.
- **A tail is adopted only when a majority holds it.** At one revision with different tails the higher
  term proves nothing (a rival's unacknowledged entry carries one too). `tail_supported` counts the fresh
  members reporting the same revision and last entry term; the writer's best-peer choice, a pull's
  snapshot fallback and an equal-revision pulled snapshot (`tail_backed`) all require a majority. A pulled
  snapshot that is refused is an error, so the member does not go on as if it had caught up.
- **Group commit.** `create`, `update` and `delete` on a CFT writer queue as `GroupSlot`s; whoever takes
  `write_mu` takes every queued write (up to `GROUP_MAX`) and commits them together, so a burst costs one
  quorum round and one fsync per member. An idle writer commits at once. `MvccStore::prepare_group` lets each
  write see the ones before it and fail alone, without consuming a revision. A write is answered only by the
  batch that took it, and only when that batch committed: when replication fails every caller in the
  batch gets the error, including writes that changed nothing, because each answer was computed against
  the state the batch would have made; a caller that goes away before then takes its slot back (`Queued`), so a write nobody
  waits for is never applied. A batch abandoned part-way answers `OutcomeUnknown`. Under BFT a batch holds one
  write: a certified batch is voted once at its height and a retry at that height must be the same statement.
- **A writer that takes no write is passed over.** A write handed to a member (`forward_write`) that it
  does not commit counts against it; two in a row spanning a lease timeout and it is not elected for a
  lease timeout (`depose`), and its next success restores it (`served`). A member that has stayed behind
  another's revision, without its own moving, for a lease timeout is not elected either (`electable`);
  a heartbeat that has not yet reported a commit is not staying behind. When every member is passed over
  all stay electable. Members see these runs at different moments, so they can disagree for a lease
  timeout about who leads; terms and the quorum decide what commits. `last_sync_error` and `sync_failures`
  on the health and metrics ports say why a member could not take the role.
- **A batch through `quasar_zap` is not atomic.** Items before a failure are committed; the reply is
  `ok:false` with their results and the `OUTCOME_UNKNOWN` text.

## Promotion eligibility (`daemon/src/ha/promoter.rs`)

`eligible(me, holder, members, records)` needs `members - quorum + 1` fresh, ready positions (two of three,
three of five): the number that must meet every majority that could have acknowledged a write. The replica
with the highest position wins, ties to the lowest id. When that many replicas answer, the lapsed `holder`
is left out of the comparison: its engine is fenced after the grace and what it holds beyond its replicas
was never acknowledged. When fewer answer, a fresh `holder` stands in for the missing ones and `me` must
match or exceed it. A swap whose outcome is unknown (`BackendError::OutcomeUnknown`) reads the lease back and
counts as won when the record is the one written (`Elector::swap`).
