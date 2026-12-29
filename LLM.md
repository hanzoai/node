# node

Start the resident daemon with `hanzod` and no arguments. Unknown commands exit before opening any services. Use `hanzo compute fleet` to list devices.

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
- A TLS key exchange other than ML-KEM-1024 on the Quasar ZAP listener or the
  cloud relay session. No hybrid group, and no setting turns one on.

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

## Restart guard (`hanzod host`, `daemon/src/ha/host/`)

A restart of `hanzo.service` restarts every pod on that server, so it goes through the guard.

    hanzod host restart --check   one line per condition; exit 0 only if safe now
    sudo hanzod host drain        hand the writer leases to a peer
    sudo hanzod host restart      check, drain, check, restart, wait to rejoin
    sudo hanzod host restart --force "<reason>"   platform already down; journalled
    sudo hanzod host guard        install the drop-in that refuses a plain stop/restart

- Conditions: the others alive with quorum; every daemon's heartbeat seen and no other started
  within 15 minutes; no writer lease held here (or movable); every replica of a hooked service
  advanced and reached what the primary held at the first reading; no restart, drain, upgrade,
  permit or policy hold; no unfenced record of any server; no replica detached or with its link down.
  What cannot be read fails.
- The database: `floor:pg` says whether a commit on the writer waits for a standby (`on`, `off`,
  `unknown`). On the server that holds `pg`, `off` or `unknown` refuses a drain or restart unless
  `--accept pg-floor`. `standbys:pg` refuses when no standby is attached and caught up; no `--accept`
  takes that. Both are what `hanzod host restart --check` prints.
- Not verified: services without an engine hook (s3, pubsub, git) have no positions.
- A hand-over pauses writes for about one lease TTL plus a renew interval (~35 s).
- A `pg` hand-over leaves the old primary needing a re-seed; it needs `--accept pg`. The old primary
  is marked only once the new one has been writable. A peer that wins the lease and cannot promote
  stands back for two lease ttls; with no peer able to, the old writer takes the lease back after the
  drain's deadline (180 s, writes paused), provided every member is read as a standby on its timeline.
  If one is not, bring its hanzod and engine back. If it is lost for good: prove it takes no write and
  never opened, delete `/hanzo/ha/pg/writer`, then `POST /v1/ha/grant` on the old writer's node.
- `--accept <service>` takes a named loss; `git` is not coordinated and cannot be moved.
- Every daemon must run the guard before any check can pass: peers without a host record fail it.
- The drop-in (`RefuseManualStop=yes`) does not cover `systemctl kill`, signals, crashes, the OOM
  killer, host shutdown, a rolling upgrade's own exit, or root removing it. Each start is
  ledgered as `ha.host.restart` (guarded) or `ha.host.start` (not).
- Records: `/hanzo/ha/host/{node/<id>,drain/<id>,restart}`.

## GPU queue worker (`hanzod worker`)

One queue: the `gpu` namespace of the cloud workflow engine. A machine is addressed by the
device id the cloud registry issued it when it linked (`dev_` + 32 hex, kept as `device.id` in
`hanzod.json`), never by what it is called: names are display only. A linked host claims only the
queues naming that id (`queue:<id>.p1..p4`, and in the embedded worker `gpu:<id>` and
`hanzod:<id>`), under that id; `hanzod worker` is the same `TasksWorker` in queue-only mode and
serves only `queue:<id>`. A host that is not linked claims nothing and its status says why. After a
410 (key revoked) hanzod keeps running, watches the key file and links again when it is replaced. A
grant ending in `*` never reaches a shared lane. Submit with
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

A claimed job runs on its own task and holds a slot until its result is delivered: up to
`tasks_worker.cpu_slots` CPU jobs (default 4, at most 64; read at start) and one GPU job, the GPU lease.
A job never unloads the resident engine: one that does not fit beside it waits
with its memory reason, and `exclusive_gpu` keeps other GPU jobs off, not the engine.
A GPU job that finds the lease held is released unfailed; a full worker claims nothing, and a finished
job wakes the loop. Only a GPU job takes the GPU lock file. The worker's own research runs are counted
(`own_research`), so they do not read as someone else's work and stop the next claim under
`when_idle_only`; a run that is not its own still does. `slots` in the worker status shows both pools.

A run's result carries `exit_code` and `output_tail` (the last 16 KiB of the transcript), and
`execution.log` with the input's `artifact_paths` is filed under its sha256 at `POST
/v1/research/artifacts`; what did not upload is listed in `upload_errors`. A failed job is one line of
`cause`, so the exit code and the tail are in it. While a job runs, each job heartbeat's
`details.output_tail` is the same tail so far. An input with `repo` (`<org>/<name>`) and `ref` (a full
commit id) runs in a fresh checkout of that commit, fetched from the Factory with the claim's IAM token.
The fleet heartbeat reports `memoryFree` in bytes.

A job's memory is what its process tree takes (macOS physical footprint, which includes Metal memory;
Linux resident pages plus GTT or unified NVIDIA memory), read at each job beat and sent as
`memory_used_gb` and `memory_peak_gb`, on the completion too. Its ledger lease holds only what it has yet
to take: what it asked for less its use, and after ten minutes `min(asked, peak + 15%)` (the peak itself
if higher) less its use. Nothing is killed for growing.

The wake stream (`sse_connected`) offers a public `https://` edge X25519+ML-KEM-768 and then ML-KEM-1024;
a `zap+pq://` endpoint is offered ML-KEM-1024 only. Why it is down is `stream_error`.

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
questions) and the runtime. `reserve_run` takes an id with one insert that reads the
holder back when the id is taken, so of any number of concurrent requests for one id exactly one reserves it.
The runtime policy is checked first. A request whose owner, digest and runtime equal the holder's is a retry:
it is given the stored run, nothing executes, `research.replay` is written to the ledger. Anything else is 409
and writes nothing, and so is a retry of a run still `running` (the 409 names the run). Rows from before
`owner` existed are nobody's retry.

A run is a local record of what the machine did: `status`, `exit_code`, artifact digests, `job_result`. This machine
posts no score, run or artifact to cloud's research routes, reads no score from a command's output, and `queue submit`
has no upload flag. `POST /v1/research/bench` runs an opted-in `hanzo-gen` harness and returns its report to the
caller. Scores come from cloud's eval service through `eval.run`.

Orphans. A `running` row is saved as `faulted` with error `interrupted` when its request is cancelled or
returns early (the command goes with it), and a `running` row older than the longest run the existing
`max_compute_seconds` clamp allows plus an hour is turned the same way when a process first opens the
database (`research.sweep` in the ledger). Nothing here limits a run's steps, time, cost or tokens.

## Job admission

The worker claims nothing while storage admission (I/O PSI or free space), a headroom floor, or an active dev
or research run holds it; `GET /v1/node/worker` reports `busy_reason`. A claimed job that does not declare
`required_backend: CPU` or `cpu_only` is GPU work: it is released and offered again while utilisation is above
`max_gpu_util_pct` or the GPU lock is held, and it holds the lock while it runs. A CPU job does neither.
The fleet heartbeat advertises placement only after an idle poll gets HTTP 204 from the
linked device's own `gpu:<id>` queue. The hint expires after two heartbeat periods.
A rejected claim clears it, even when registration and other queues still work.
For a resident memory evaluation, the worker samples all CUDA devices again before each item.
A stale reading, a missing device reading or a generation change cannot establish an idle host.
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

For development only, the `probe` arm can attest entropy, salience and interference
before the first answer token. Only three integers in millionths pass the filter. All
other arms reject the probe. No activation vectors enter the record.

## VM node (production k3s)

`node.vm` in `hanzod.json` (`daemon/src/vm_node.rs`) runs this box's k3s server inside one `hanzo-vm`
guest that hanzod starts and leaves running. The guest's server joins the cluster the host's k3s
belongs to: same datastore (the Quasar kine endpoints), same server token. No `node.vm`, nothing runs.

**Why a node VM, not a pod per microVM.** arm64 hosts cannot converge kata-clh; services that use
hostNetwork or hostPort are refused by the declared pod policy; the end state keeps the host kernel
free of k3s. The node VM is the boundary for the system tier. Kata classes stay the boundary for
tenant and untrusted lanes. Those cannot nest in the guest (no nested KVM), so the VM node is
TRUSTED-INFRA: it never carries a microVM qualification label, and the mirror refuses to copy one.

**Config** (strict: unknown fields, bad values and files the user does not own refuse the section;
nothing starts on a bad one): `name`, `cpus`, `memory_mb`, `root_mb`, `data {path, size_gb}`,
`net {tap, mac, ip "a.b.c.d/N", gw, dns?}`, `datastore [http://ip:port]`, `token` (a KMS path, never
a value), `peers [ip]` (must hold the VM's ip and gw), `guard {lan?, extra}`, `tls_san`, `labels`,
`taints`, `mounts [{host, guest, write}]`, `mirror {node, labels [keys], taints [keys]}`, `k3s`,
`stop_timeout_s`, `autostart`.

**Mounts.** `mounts[].guest` may be any path outside the guest's own (`/proc /sys /dev /run /etc/hanzo
/etc/hanzo /opt/host-bin /var/lib/hanzo /var/lib/kubelet /var/log/pods`). Host directories live
under `/srv/hanzo-host/<name>` in the guest; a cutover starts with guest path equal to host path so
existing hostPath volumes resolve unchanged.

**Mirror.** `mirror.labels` and `mirror.taints` name keys; the values are read once from the host node
into `mirror.json`, which is never refreshed (the host node goes). A key that is absent on the host
node refuses the start. Refused at load, whatever the host carries: any key with
`node-restriction.kubernetes.io`, any under `kubernetes.io`, `k8s.io`, `k3s.io`, and `hanzo.ai/kata*`,
`hanzo.ai/kvm*`, `hanzo.ai/microvm*`. hanzod never writes RuntimeClass, admission or approval objects.

**Lifecycle.** The guest is the transient user unit `hanzo-node` (`systemd-run --user`, `Restart=always`,
`KillMode=mixed`, `TimeoutStopSec = stop_timeout_s + 30`), so it survives hanzod restarts and
self-updates; the user needs lingering. The unit's description carries `digest=<sha256 of the config>`.
At start hanzod reads the unit: same digest, adopt; other digest, report `drift` and leave it; absent,
start it when `autostart`; stopping, wait. Only `POST /v1/cluster/up {"mode":"vm-node","restart":true}`
replaces a running guest (202 when it started one, 200 when there was nothing to do, 409 while it is
stopping). `POST /v1/cluster/down {"mode":"vm-node"}` stops it; hanzod's own stop never does.
`GET /v1/cluster` carries `vm_node {configured, unit, digest, drift, ip, ready_api, node_ready, joined}`
and driver `vm-node` when the unit is active. Pods are not drained on stop: stop stateful work first.

**State** `<data>/node/` (0700): `config/` (read-only in the guest: `config.yaml`, `registries.yaml`,
`guard.nft`, `boot.sh`, `token` until joined), `out/` (read-write in the guest; k3s writes its
kubeconfig there and hanzod never reads it: a consumer copies it and points `server` at the VM's ip),
`k3s-seed.yaml` (allowlisted keys of the host k3s config, taken once: `kubelet-arg`,
`kube-controller-manager-arg`, `kube-scheduler-arg`, `kube-cloud-controller-manager-arg`, `disable`,
`tls-san`), `mirror.json`, `joined`.

**Token.** Until the node has joined, hanzod reads it with `hanzo kms secrets get <path> --env prod --as
hanzo --json`, writes it 0600 beside `config.yaml` (`token-file`), and removes both the file and the
`token-file` line the moment the node object reports Ready, then writes `joined`. k3s keeps the token
on the data disk, so a joined node never asks KMS again. The token is in no argv, env, log or error.

**Data disk.** One preallocated file (`data.path`, ext4, label `hanzo-node`) the guest sees as
`/dev/vdb` under `/var/lib/hanzo/k3s`, with the kubelet state and pod logs bound from it. Made once,
whole or not at all, and refused when the host would pass the storage admission rule (95% full, with
the protected floor). An existing file is never touched.

**Guest guard.** `guard.nft` loads before k3s; boot stops the VM if nft is absent or refuses it. The
data ports (5432 6380 6381 8080 8888 9333 18080 18888 19333) answer `peers`, the pods (10.42.0.0/16)
and loopback; the control ports (6443 10250) answer the LAN (the VM's own subnet unless `guard.lan`),
`guard.extra`, the pods and loopback. A raw prerouting table at priority -300 drops pod traffic to the
LAN on 22 2379 2380 3690 6443 36900, before DNAT, whatever network policy says.

**Failures.**
- hanzod restarts: the guest runs on; hanzod adopts it.
- `hanzo-vm` exits: systemd restarts it in 5s; `boot.sh` mounts the disk and loads the guard again.
- KMS down on a cold start of a node that has not joined: 503, nothing allocated, nothing started.
- Datastore quorum lost: `ready_api` false; hanzod does nothing, k3s retries.
- Data disk file missing: hanzod makes a new empty one, which is a new node identity; delete the old
  node object and its node-password secret first.
- Host disk full: a new disk is refused with 507; an existing disk is allocated, so the guest cannot
  fill the host.
- No overlay in `/proc/filesystems`, no bridge netfilter, no `nft`, or no mount of the disk: the
  guest stops with the reason on its console.

**What the host needs from root, once.** A routed TAP named `net.tap` holding the VM's gateway
address, with forwarding and proxy ARP so the VM's address answers on the LAN; `loginctl
enable-linger` for the user; a `hanzo-vm` that takes `--net tap=,mac=,ip=,gw=[,dns=]`, `--attach`,
`--stop-timeout`, and mounts when its working directory is `/`; a guest image with `nft`, `ip`,
`iptables`, `sh`, `curl` and a kernel with overlayfs, br_netfilter and nf_tables counters and sets
(no modprobe, no python3, no mke2fs there). Cutover order and addresses are in `internal`.

**Tests.** `cargo test -p hanzod --lib vm_node cluster::`, dispatched with `hanzo-research dispatch`.
They run the real `mke2fs`, `posix_fallocate`, `sh -n` and `nft -c` (in a user and network namespace),
a real TLS probe, and a runner function in place of `systemctl`, `systemd-run`, `kubectl` and `hanzo`.

## Node IAM

`daemon/src/auth.rs` checks IAM discovery, the unique signing key named by the JWS,
the ML-DSA-65 signature, issuer and expiration before the daemon admits its owner.
The issuer contract is Hanzo IAM `pkg/schema.AlgMLDSA65` (`MLDSA65`, `kty=MLDSA`,
base64url `x`). A change to the published key format requires a coordinated IAM and
node release. Machine registration and CLI bearer verification are separate checks.

No network: the last good issuer and key set are kept in `<data>/signin.json` (0600). After ten
minutes a token naming a held key is judged at once and the set is read again in the background; an
unheld key is read for while the caller waits. A key IAM withdraws stays accepted until a read
succeeds. The socket admits only hanzod's own user, so a bearer there that cannot be verified
(opaque key, lapsed, no keys and no network) is answered as none; a verified bearer for a person
not signed in here is still 401. Over HTTP an unverified bearer is 401.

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

## HA failover: what happens by itself, what halts, what to do

Two rules: never two writers, and halting is better than a bad write.

### What happens by itself

A member counts a lease as lapsed once its expiry and grace have passed and the member has watched that
record for its whole ttl and grace, by its own clock. It then writes `/hanzo/ha/<service>/lapse`, and only
positions written after that mark count. A member that was publishing a moment before is read again before
anything is decided without it. After every hanzod has restarted, the first election therefore waits about
40 s. With a 30 s lease and 5 s steps, one server failing is replaced in about 45 s.

A stopped or killed hanzod leaves a fenced engine: an orderly stop ends the coordinator's steps, then
fences; `ExecStopPost=-/usr/local/bin/hanzod ha-fence` fences after any other stop. A unit installed
before this needs that line added (`hanzod install`, or a drop-in with `[Service]` and that line).
Not covered: a hanzod that hangs and is not stopped, since the unit has no watchdog. A host that loses
power needs no fence.

### The unfenced record

A node that cannot show its engine is fenced writes `/hanzo/ha/<service>/unfenced/<node>`, with whether
the engine's durability floor was on and when it was written. The node writes it again on every step and
removes it when its engine confirms a fence or a keepalive. Another member is elected past it only when
the floor was on, the record is no older than one lease, and every other member is a primary or a replica
told to follow no one (Postgres `primary_conninfo = ''`, KV `REPLICAOF 127.0.0.1 1`). The new lease
points them at the new writer. A record whose writer is gone ages out and halts.

The floor is on only when the engine holds the configured one and only members can satisfy it:

- Postgres: `synchronous_standby_names` is the hook's configured value (`HANZO_HA_PG_SYNC_NAMES`, or what
  the replication slots give), every name in it is a member id (never `*`, which is the default with fewer
  than two slots), `synchronous_commit` is not `off` or `local`, and no role or database sets it
  (`pg_db_role_setting`);
- KV: `min-replicas-to-write` is `HANZO_HA_KV_MIN_REPLICAS`, `min-replicas-max-lag` is 1 to 10, and the
  writer feeds no more replicas than there are members publishing that they are attached.

An open that fails part way (promote or reopen) fences the engine again, and reads as no floor until an
open completes.

It counts only as the step that records it read it. A position reading cut off by the publication budget, or
one that fails while the writer probe still finds the engine writable or cannot verify it, turns the floor off
until it is read again. The one reading carried over is for an engine that is lost: the hook answers that it
cannot read it, and the probe gets no answer or finds no writer. So an engine that hangs (a paused VM, a
stalled server) halts instead of failing over.

The proof still rests on these, which hanzod does not check:

- member ids are the standbys' `application_name`s;
- no application session sets `synchronous_commit = local` or `off` for itself;
- the KV server's config file sets `min-replicas-to-write 1`, so a restarted engine keeps the floor
  (`CONFIG SET` does not survive a restart);
- a replica that detached stays detached. A KV pod that restarts follows whatever its start script says,
  and its last record may say detached for up to one lease.

KV replication is asynchronous. "Cannot acknowledge writes" means `min-replicas-to-write` with every
replica detached. Writes acknowledged before that and not yet replicated are lost; a replica cut off
without closing its link is still counted by the old master for `min-replicas-max-lag` (10 s). The ledger
entry of such an election says `passed the unfenced record of <node>`.

A lease won and then found beside a record, or one whose records could not be read, is given back: the
previous holder is its holder again, expired, at the new epoch, and its engine counts as ahead.

No read or write of the quorum beside the lease's own swap is waited for past its deadline: a quorum that
does not answer does not hold up a fence, and the record is tried again on the next step. A late write is
a compare-and-swap on what was read in time.

The hook call on `zap+unix://` is version 2: it carries whom a promotion did not read, a detach, the lease
deadline, and every field of a position that an election reads. A refusal carries its reason. Caller and
hooks are one binary; a mismatch is refused, never guessed at. A keepalive whose ttl ran out while it
waited is refused.

### What halts, and what to do

| Halts when | Prove | Do |
| --- | --- | --- |
| A record stands and the floor was off or unknown, or the record is older than a lease | that node's engine takes no write: its server is off, or its database pod is stopped and cannot be restarted | delete the record |
| A record stands and a member has not detached (down, hook not answering, or no follow conninfo) | bring that member back; otherwise the same proof as above | delete the record only with that proof |
| A hung hanzod | the same | stop it (`ha-fence` then runs), or power the server off |
| Every KV copy came back as a replica | which copy is fullest | `REPLICAOF NO ONE` on it, then `POST /v1/ha/grant` on its node |
| A Postgres primary was superseded | | re-seed it from the new writer |
| The only live Postgres copy is a fenced primary and its lease ran out | no newer writer superseded it | `POST /v1/ha/grant` on its node |

A grant reopens a primary hanzod fenced only when the lease names this node (or there is no lease) and its
fence record carries no `reseed_above`: it takes the lease at a new epoch and promotes the engine. It refuses,
and says which, when the engine is a standby (grant on the primary's node), when it was superseded (re-seed it;
only if no other copy was ever writable after it, prove that, stop hanzod, remove `reseed_above` from
`HANZO_HA_PG_FENCE_FILE`, start and grant), when the lease names another node (grant there), and when it is
read-only by someone else's hand (reset `default_transaction_read_only`, then grant).

"Unreachable" proves nothing. To delete a record, stop the hanzod that wrote it if it runs (a step would
write it again), then delete the key through the store's etcd listener (`HANZO_HA_LISTEN_ADDRESS`, with its
client certificate): `etcdctl del /hanzo/ha/pg/unfenced/<node>`.

For the KV copies, a refused grant and the log of an ineligible member list each member's position. A
copy shown as `none` restarted and has not linked, so it reports no offset: compare `DBSIZE` and the
files on disk. hanzod does not choose.

### Availability this costs

- A holder's plain restart stops writes for as long as it takes. `hanzod host restart` drains first: the
  holder fences its engine and lets the lease run out, and a peer is elected as above, so writes pause for
  about 40 s and not for the restart. A grant never preempts.
- A Postgres crash halts for an operator when the floor is off or was never read, or when
  `HANZO_HA_PG_FOLLOW_CONNINFO` is not set (no standby can detach).
- So does any crash while the floor names `*` or a non-member, a `synchronous_commit` override exists, the
  KV writer feeds a replica that is no member, or its lag bound is above 10 s.

### Upgrade from main

The unsafe step: the old holder closes its hooks and may then spend up to 90 s stopping with its engine open.

1. On every node install the binary and the unit's `ExecStopPost`, then `systemctl daemon-reload`.
2. On every node send `takeover=false` for `pg` and `kv` (`PUT /v1/ha/config/<service>`): it applies only
   on the node it is sent to.
3. Restart the nodes, the lease holders last.
4. Restore `takeover` on every node. A lapsed Postgres stays read-only until then.

Until every node is upgraded: old nodes ignore unfenced records and write no lapse mark, rank Postgres
standbys by replayed WAL, and their hooks report neither the floor nor `detached`.

### Rehearse on a real three-node cluster before production

Keep a client writing directly to the old engine throughout, and record what it is acknowledged.

| Do | Expect |
| --- | --- |
| Block hanzod to engine traffic on the holder | no acknowledgement from the old writer after the new one's first |
| Repeat with `synchronous_commit` off, then with an extra standby | both halt |
| Stall Postgres, release it for one step, stall it again | an unfenced record exists; one writer at most |
| `kill -9` hanzod with its restart disabled | the engine is fenced within seconds; one writer after about 50 s |
| Pause the engine's VM for 60 s | nothing is acknowledged when it wakes |
| Restart a detached KV pod in the middle of an election | one writer |
| Reboot all three | Postgres returns by itself; KV refuses a grant and says what to do |
| Upgrade from main as above | one writer throughout |

## HA Postgres sessions

Every hanzod Postgres session (the writer probe and the hook's SQL) goes through `ha::pg_tls::connect`:
TLS 1.3, ML-KEM-1024 as the only key exchange group, ML-DSA as the only server signature, the server
verified against the CA the conninfo names and against the host it dials. The conninfo file
(`HANZO_HA_PG_CONNINFO_FILE`) must carry `sslmode=verify-full` and `sslrootcert=<path>`, the path a
KMS render writes. There is no plaintext or classical fallback.

No session is one of two things (`pg_tls::Refusal`). A server that does not answer is `Down`, and the
probe reads `Unreachable`. A conninfo, a missing CA file, a certificate the CA did not issue or that
is expired, a name it does not hold, a server that refuses TLS or offers no ML-KEM-1024: that is
`Misconfigured`, no evidence about the server, and the probe reads `Verdict::Misconfigured`. A
`Misconfigured` probe never takes or grants a lease: a node without the lease does nothing. A
holder keeps the lease it holds (renewing, outcome `misconfigured`, `authorized` true) because the
probe cannot judge its writer, but only while its hook's `/position` reads the engine as a ready
primary fenced at the lease epoch, and for no more than five minutes from the first failed probe
(a working probe restarts the count). Past either, the renewal is withheld and the engine fenced,
so a process that answers where the server should be, or a certificate left broken, pins nothing.
The reason is in the hanzod log (`hanzod ha pg probe misconfigured`). Fix the certificate or the
CA; the next probe recovers.

`HANZO_HA_PG_ADDR` is the address standbys dial: an IP and a port (`10.0.0.57:5432`,
`[2001:db8::1]:5432`), parsed whole; a name or anything else stops hanzod starting. The hook
parses the follow address the same way before it puts it in `primary_conninfo`.

`HANZO_HA_PG_FOLLOW_CONNINFO` is the walreceiver's `primary_conninfo` template and must verify the
writer: `sslmode=verify-full`, `sslrootcert=<path>`, `port={port}`, and the writer's IP as either
`host={host}` (the certificate holds that IP) or a fixed `host=<name>` beside `hostaddr={host}` (the
certificate holds that name). No other placeholder, no repeated key. A template that does not meet
this stops the hook building.

A demoted primary does not rejoin by itself: `follow` answers 501 and the member stays fenced until
its volume is re-seeded from the new writer; hanzod runs no `pg_ctl` or `pg_rewind` (the data
directory is inside the sql pod). Such a member holds writes the new writer never saw, so it must not
win the next election. Its demote by another node's lease marks the hook's fence file
(`reseed_above`: the engine's timeline then, the last one the hook saw when the engine cannot be
read, `u64::MAX` when it has seen none); `/position` reports `reseeded: false` until the engine is
a standby on a later timeline whose volume was restored from a base backup that began on one, and
the hook refuses `/promote` meanwhile. The timeline alone proves nothing, since an old primary that
replays an archive reaches the new timeline with its tail in its files: the proof is the
`START TIMELINE` of `backup_label.old` in the data directory, read through `hanzo_ha.backup_label_timeline()`:
a SECURITY DEFINER function a superuser creates with `daemon/src/ha/hooks/provision.sql` (it reads that one
file and returns that one number, and the hook's role holds `EXECUTE` on it and on nothing that reads a file:
`pg_read_file` reaches `global/1260`, every role's SCRAM verifier, and `server.key`). A role that cannot call
it, a volume with no label and a label of the old lineage all read `reseeded: false`.

The hook's role is no superuser. A promote, a follow and a slot creation are refused (502) unless the session
that runs them says `is_superuser` is `off`: `PgSessions::exec` reads it on the connection that runs the statement,
for every such statement, and `/position` and the backup-label read carry it in their own row. A fence runs
whatever the role (`exec_any`): the dead-man switch, a restart and a demote fence an engine whose conninfo still
names a superuser, and log it (`ha.hook.pg.superuser`), since fencing only makes the engine safer. The fence is
`default_transaction_read_only = on`, `synchronous_standby_names = 'FIRST 1 (hanzo_fenced)'`, a reload, and
`hanzo_ha.drop_writers()`. Those are defaults a session may override (`SET default_transaction_read_only = off`,
`SET synchronous_commit = local`), so the fence stops every client that keeps them and ends the sessions of roles
that are not superusers; a client that connects afterwards and sets them writes, and only the writer's
`pg_hba.conf` (an application role refused on a fenced member) stops it. A role that cannot call `drop_writers()`
(`42501`, `42883`) fences without it and logs `ha.hook.pg.drop_writers`; any other error fails the fence.
`provision.sql`, run as `psql -X -1 -v hook_role=<role> -f provision.sql` (it sets `ON_ERROR_STOP`, refuses
`AUTOCOMMIT` off and anything but one transaction), creates the role (NOSUPERUSER, NOREPLICATION) and strips one
that exists: refused when it owns an object in any database or holds a grant in another database, then
`DROP OWNED BY`, its members revoked and its per-role settings reset, a membership beyond `pg_read_all_settings`
refused; the run stops if anything of it remains. It grants `ALTER SYSTEM` on `default_transaction_read_only`,
`synchronous_standby_names` and `primary_conninfo`, `EXECUTE` on `pg_promote`, `pg_reload_conf` and
`pg_ls_waldir`, and `EXECUTE` on three SECURITY DEFINER functions it creates: `backup_label_timeline()`,
`drop_writers()` (ends the client sessions of roles that are not superusers, the hook's own role's excepted) and
`ensure_slot(name)` (a physical slot, a right of REPLICATION the role does not hold). `ALTER SYSTEM` on
`primary_conninfo` takes any value (Postgres cannot limit a parameter grant to one), so the replication role signs in
with a certificate, or with a password under `require_auth=scram-sha-256` (libpq 16) written in the template. The
follow template carries no `password` and no fixed `hostaddr`. Not run against a live Postgres. A mark of `u64::MAX` is never exceeded; the re-seed of
that member ends with removing `reseed_above` from its fence file, hanzod stopped. `/position` also
carries `timeline` (the newest timeline in `pg_wal`, read with `pg_ls_waldir()`, so the hook's role
needs it) and `fenced_epoch`. A promote clears the mark. `ha::promoter::eligible` ranks members by
timeline then position, and a member that is not `reseeded`, does not say, or is a primary fenced
below the lease epoch never promotes and is not counted as ahead. A hook that does not report
`reseeded` (an older hanzod) blocks every takeover until it is upgraded.

## The engine: lease, drain, swap (`daemon/src/engine/swap.rs`)

hanzod runs `hanzo-engine` as its own child process, one per GPU, and nothing else on a box starts
one. `Engine::lifecycle` is the lease on the GPU: a load, reload, swap, unload or autostart waits
its turn behind whoever holds it, in order (`GET /v1/ai/status` `lease`: the holder, its phase, how many
wait, the requests being served, the last swap). Only `unload` cancels a start in progress; nothing else
kills a running engine or a start that is under way.

A request holds a `Flight` while the engine serves it (`resolve_inference_target` returns a `Target`
with it; the streamed proxy holds it to the last byte; a resident generation and a bot completion take
one too). A change that stops the engine shuts the gate and waits for the flights to end, up to
`engine.drain_secs` (900). A request that comes meanwhile is a 503 with `Retry-After: 30`. When the drain
outlasts its limit the gate opens and the change is refused (409 `busy`); the engine was not touched.
Callers that dial the engine's own port bypass the gate: use `/v1/ai`.

A serving engine that exits, or whose `/health` says `engine_unresponsive`, is stopped, unlisted and
started again by the supervisor pass (`Engine::supervise`, `engine/recovery.rs`), with or without
`autostart`: at once the first time, then 10 s doubling to 5 min until one serves ten minutes. Demand
starts wait out the same delay; a load, reload or unload clears it. A declared `engines[]` entry is a
separate child (`ManagedEnginePool`): its refusal does not touch this one.

`POST /v1/ai/swap` (operator, bearer; also `/v1/engine/swap`) `{version?, checkpoint?, sha256?,
drain_secs?, admit_secs?}`: drain, stop, start the new plan, verify, release. `version` names
`hanzo-engine-<version>` beside the binary in use (`engine.bin`); `checkpoint` is a directory the
primary model of `engine.config_file` is re-rooted onto (a copy under `<data>/engine`, the operator's file
is not touched; without a config file it becomes the model to load). The new engine is accepted only if it
says so itself (`GET /v1/learning/identity`): a `base_model_sha256` that is the one asked for (`sha256`), or,
with no new checkpoint, the one that ran; an `engine_version` equal to the first dash-part of `version` (and
a `binary_sha256` equal to the file's when it reports one); every model the old one served. Then, and only
then, `engine.bin` / `engine.config_file` are saved. Anything else stops it and starts the previous plan
again (502 `rolled_back`, `restored`); an unload during the swap cancels it and restores nothing (409).
An engine hanzod did not start, on the engine port, is refused (409 `foreign`). The engine alone decides
whether a model fits: it reads the checkpoint's headers and reserves on the shared ledger, and hanzod keeps no
estimate of its own. What hanzod adds is the node capacity policy's memory, written to the ledger as
`ceiling_bytes`, which every engine on the node holds to. `admit_secs` starts a refused engine
(`ERR_UNIFIED_MEMORY_ADMISSION_DENIED`) again until it fits; nothing running is stopped to make room. Reads of the engine (`GET` through `/v1/ai`, `/v1/learning/identity`) never start one.

`GET /v1/inventory`, `/v1/cloud/state` and `/v1/learning/identity` are answered by hanzod itself (`/v1/node/inventory`,
`/v1/ha/public-state`, the engine's own); none waits on a local cloud host or its pin (`daemon::read_door`).

CLI: `hanzo model status|load|unload|swap --version V --checkpoint DIR --sha256 H --drain S --wait-memory S`.

## Reading the cluster (`daemon/src/cluster/read.rs`)

`GET /v1/cluster/resources?kind=K&namespace=N[&name=X]` (also under `/v1/k3s`) is `kubectl get K -o json
--show-managed-fields` for a SuperAdmin and no one else: a verified token whose `owner` is `admin`
(`Principal::is_superadmin`). The machine's socket without a bearer, an `sk-`/`hk-` key, an org admin or
owner, and an open probe are refused 403.

- Kinds: deployments, daemonsets, configmaps, networkpolicies, roles, rolebindings, events (namespaced:
  `namespace=<name>` or `all`); clusterroles, clusterrolebindings, validatingadmissionpolicies,
  validatingadmissionpolicybindings (cluster-scoped: no namespace). Anything else is 400.
- Secrets are refused 403 before the list is consulted, in any spelling (any `kind` containing `secret`,
  lists included); `kubectl` is not run.
- Every read is a ledger line (`cluster.read`) written before `kubectl` runs; a read the ledger cannot hold
  is not made (503). Refusals are `cluster.read.refused` with a `reason`.
- Names are validated (no leading `-`, no spaces, commas, or `%`); argv is passed as separate entries.
- Replies over 32 MiB are 413: narrow by namespace or name.

## Compute attestation (`daemon/src/attest/`, HIP-1479)

One path: the engine measures and reports; hanzod records; the A-chain takes the hashes. The engine
holds no key, signs nothing and serves no log. After every generation (`attest::lane`: chat
completions, completions, messages, responses, `train/clients/*/sample`; whole or streamed, over ZAP
or the loopback view) hanzod reads `GET /v1/learning/identity` (each time: the quantization moves on `/v1/re_isq`; only the hardware tier is cached per `Engine.generation`) and the
reply's `timings.run` (`usage.run`, or `run` for a sample; for a stream the last 64 KiB), and appends
one `engine.attest` line to `<data>/attest` (the action ledger format, 0600; a hash chain: each line carries `prev`, the SHA-256 of the line before it, and a line is returned a record id only after it is fsynced; hashing, not signing, so it shows an edit, a dropped or an inserted line, it does not stop a host that rewrites the whole file):

| A-chain field | What hanzod records |
| --- | --- |
| `ModelSpecHash` preimage: `weightsRoot`, `tokenizerRoot` (+ effective chat template), `configRoot`, `quantRoot` | `weights_root`, `tokenizer_root`, `config_root`, `quant_root`: `keccak("hanzo/attest/root/v1" \|\| group \|\| 0 \|\| (name \|\| 0 \|\| sha256)...)` over the engine's per-file SHA-256 (`artifacts`: every file its loader opened, by role), sorted by name; the effective chat template joins `tokenizer`, the in-situ quantization (`quantization`, hashed as reported; moves on `/v1/re_isq`) and `hf_quant_config.json` join `quant`. Register these four roots in `AIModelRegistry`; `architectureHash`, `tensorRoot`, `licenseHash`, `lineageRoot`, `engineCompat` are the registrant's. |
| `PromptHash` | `SHA-256("hanzo/attest/prompt/v1" \|\| 0x00 \|\| nonce \|\| input_ids \|\| item \|\| request)`, each digest as its 32 bytes: gen `spec/fixtures/preimage.json`, the one definition. The caller sends only the nonce, in `x-hanzo-request-nonce` (64 lowercase hex). `input_ids` is the engine's `input_ids_sha256` for the run; `item` and `request` are `item_sha256` (SHA-256 of the last message's content: a string's bytes, else its canonical JSON) and `request_sha256` (`SHA-256("hanzo/attest/request/v1" \|\| 0x00 \|\| canon(body))` of the body without that message and without `stream`, `stream_options`, `user`), which hanzod computes from the request body as received, before the model name is resolved to the served one. Nothing else is read from the caller. A request without a nonce has no `prompt_hash`; a header that is not a digest is refused (`malformed`), so is a nonce on a request with no message (nothing to bind). A nonce is spent by the record that carries it (kept in the file, read back at boot); a second request with it is refused (`reused-nonce`), whoever sends it. The record also holds `item_sha256`, `request_sha256` and hanzod's own `config_hash` (`SHA-256("hanzo/attest/config/v1" \|\| 0x00 \|\| sampling_sha256 \|\| weights_root \|\| tokenizer_root \|\| config_root \|\| quant_root)`, not part of the A-chain hash). |
| `CanonicalOutputHash` | Not derived here. gen's spec defines it as `SHA-256("hanzo/attest/output/v1" \|\| 0x00 \|\| completion_sha256 \|\| output_ids_sha256)` over the SHA-256 of `choices[0].message.content` and the engine's `output_ids_sha256`; the record carries the engine's side of it: `input_ids_sha256`, `output_ids_sha256` (token ids prefilled after templating and every server-added context, and committed), and `sampling_sha256`. |
| `Attestation.Kind` | `declared_tier` from `tee.rs`: what the host says of itself (`nvidia-smi` on the PATH, `/dev/sev-guest`). `hardware_attested` is false and `tee_quote` null: it is true only for a quote collected and verified, and no code collects one yet. |

The line says `recorded: true`, not `attested`: it records what the engine measured and the host declared. A whole reply carries `x-hanzo-run-record` (the record id) or `x-hanzo-run-refused` (`unmeasured-model`,
`no-run-record`, `unhashed-input`, `malformed`, `engine`, `reused-nonce`, `ledger`); a refused generation is answered and noted
with `recorded:false` and the reason, and has no id. `ledger` is a line that could not be written and fsynced, or a file whose chain is broken at boot (`ledger::verify`): a broken chain is not extended.

`GET /v1/engine/identity` (also `/v1/ai/identity`) serves what the engine measured of the loaded model without the engine's own port, which a host fence can refuse to a client shell: `identity_sha256`, `base_model_sha256`, `binary_sha256` (null when the engine could not read its executable), `runtime_state` (`unmeasured:<label>`: what serves beside the model and no digest covers), `model_id` and the `generation` it was read under. hanzod reads it from the engine (`attest::engine_identity`, the read a record makes, bounded by `attest::IDENTITY_TIMEOUT`, 5 s) when a load or reload completes and keeps it for that generation; a forwarded request that is neither a read nor a generation (`/v1/re_isq`, an adapter, a memory bank) drops it and the next call reads again; a standalone engine that hanzod does not manage is read every time. The call never starts an engine (503 `no engine is loaded`), a model the engine did not measure is 409, an engine that does not answer in time or answers with no digest is 502; no digest is filled in. Answered under the same standing as `/v1/engine/status`: hashes only.

Unmeasured: tensor-level roots, the engine binary (no `engineRoot`), and the hardware quote. A model
whose loader does not measure its files (embedding, speech, diffusion, jepa) answers identity with 409
`unmeasured` and its generations are refused. `rounds > 1` is an agentic request: the digests chain its passes.

Nothing is submitted to the A-chain from here. A task opens only from a committed C-chain intent and
settles on N operator commits and reveals; the A-chain has no route that takes one hanzod-served
generation. The ledger line holds the fields that commit and reveal take. The Rust EVM
(`vendor/lux-evm/src/poai`) credits only the ML-DSA-65 cert-set lane and refuses an envelope that
carries the Corona lane; hanzod verifies no A-chain envelope and needs neither.

## `eval.run` (sealed evals)

`daemon/src/tasks_worker/eval.rs`. Cloud's eval service enqueues one shard (1 to 25 items) on this machine's own
lane (`gpu:<device id>`, at any tier); any other lane is released unfailed
(`eval_needs_pinned_lane`), and a queue job is refused. Cloud submits for the filer. Owner authorization,
a quiet host and memory admission still apply. A configured fleet token command must succeed.

Job: `{v:1, eval, arm, shard, route, items:[{item, nonce, body}]}` (keys cloud stamps with a leading `_` are
allowed, any other unknown key is refused so a gold answer cannot ride along). `route` is
`{kind:"engine", model, checkpoint_sha256}` or `{kind:"provider", provider, model}`. `body` is a JSON string, at most
256 KiB, naming `route.model`, not streaming; `nonce` is 64 lowercase hex, unique in the job. A job that is not v1,
has more than 25 items or carries an invalid body fails with `InvalidConfig` before anything runs.

Engine route: the engine's measured `base_model_sha256` (`GET /v1/learning/identity`) must equal `checkpoint_sha256`
before the first item, every reply's `served_identity.engine.checkpoint_sha256` and ledger line must name it, and the
whole measured identity must be unchanged after every item. A mismatch discards the shard.
The worker sends each body unchanged to the resident native engine via `Engine::generate_resident`
with `X-Hanzo-Request-Nonce: <nonce>`. It never starts a model or falls back. A session memory shard
reserves `memory_gb:8` with `required_backend:"CUDA"`. The local record binds the completion hash,
execution timings and memory counters without persisting any text. A local record alone cannot
establish hardware attestation. The sample carries the ledger line from `x-hanzo-run-record` verbatim under `attest`
(`Attestor::line`, `Ledger::find_recent`, newest 1 MiB), or `attest: null` and an `error` when attest refused or
recorded nothing. Provider route: `{api}/v1/chat/completions` with the worker's own lease credential, no redirects,
`attest: null`.

Result: `{v:1, eval, arm, shard, samples:[{item, completion, finish, usage, wall_us, served_identity, attest, error}]}`.
`served_identity` is the reply's own value, verbatim, valid only as gen's `identity.rs` defines it (`engine` for an
engine route, `provider` for a provider route); a reply without one is an error sample with an empty completion. The
worker never grades, sees no gold and writes no job-level identity. A shard's items run in order, each bounded at 900 s.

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
  end (`hardstate::fault_of`). A disk out of room (`ENOSPC`, `EDQUOT`) is `Fault::Full`, and so is a log
  database that stopped itself after a failed write once the store has seen the disk run out of room; a
  database that stops before the store saw why is `Fault::Broken`: the heartbeat loop calls `recover` each tick, which writes a
  mebibyte probe file, reopens the log, rebuilds the index from it exactly as a restart would, and clears
  the stand-down only if the reopened log holds every entry the member acknowledged (revision at or above
  its own, same last term); otherwise the store is broken. A majority out of room rejoins with no restart
  once space frees. Every other refusal (`EIO`, `ETIMEDOUT` from the filesystem, a corrupt log, a panic
  under the commit lock, a BFT journal a vote broke) is `Fault::Broken` and ends only with a restart. A
  `Broken` fault is never downgraded. A BFT term that did not reach the journal is judged as the term file's
  is (`judge_bft_persist`): out of room stands the member down, anything else halts it. A write the log
  refused reports `OutcomeUnknown`, never a clean failure: a reopened log can read back an entry whose
  sync failed.
- **A key the log database cannot hold never reaches it.** Keys are 1 to 65535 bytes (`store::key_fits`).
  The writer refuses another key at `prepare_*`; every inbound append, snapshot push, BFT vote request,
  certified commit and pulled sync is checked before the term is promised and before the commit lock is
  taken; `commit_records` and `install_snapshot` check again before the lock; the log database's own
  entry points return an error rather than reach its assertion. A panic under the commit lock poisons it,
  which marks the store `Broken` and stands the member down. A log that already holds such a key is refused at open, naming the revision and the key's length,
  because every member holds the same log and each would stop at its next compaction.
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

## A promote swap with an unknown outcome (`daemon/src/ha/lease_coordinator.rs`)

Lease reads share one renewal interval with acquisition of the elector lock, capped at five seconds.
Position reads and readbacks each have the same bound. At most two backend reads per elector may
finish replica repair after the waiter leaves. A late answer cannot grant authority or start a swap.
The deadline never cancels or retries a lease write. Renewal timing uses the exact fractional UTC
timestamp. Expiry still rounds down to the whole second so older peers fence at the same instant.

A lease swap whose outcome is unknown (`BackendError::OutcomeUnknown`) reads the lease back and counts as
won when the record is the one written (`Elector::swap`); any other read leaves the takeover unclaimed.

## Proof-of-AI attestation (`chain/poai`, `daemon/src/settle.rs`)

Plan: each validator derives a closed epoch's records from evidence it verified
and the chain it runs, signs them with its own `pq_consensus.key`, and a
proposer assembles 4 of 5 into zero-fee type-0x50 `mint`s. Spec: HIP-0001,
HIP-1479; receipt wire: version 3 as `attestor/receipt`.

- On for `hanzo/<network>` (mainnet 36963, testnet 36962) only where
  `<chain data>/hanzo/<network>/poai.json` exists. Same bytes on every
  validator: `{"issuers":[hex ML-DSA-65],"quorum":n,
  "wei_per_micro_usd":n,"operators":{"<receipt node id>":"0x<address>"},
  "anchor":"<124-byte AnchorAttestation, hex>"}`. The chain needs
  `aiMiningConfig` in its upgrade file.
- Anchor: signed only when it equals the pinned `anchor`, is the next
  generation, lies inside the era schedule and its `cumulative` is the chain's
  native genesis supply. Proposer `(now / 600) mod n` sends `applyAnchor`;
  mints follow, for epochs the anchor did not replay.
- Evidence: the node signs `Compute` with `identity.key` for each recorded
  engine run (workload = the run record handle); a pinned issuer signs `Usage`.
- Fee: `record.fee = paid_micro_usd * wei_per_micro_usd`; `fee >= gross` or the
  claim earns nothing. One request at quality 100 per run. Era 0 only.
- Sequence: gapless from the anchor floor. `issued` = epoch end + 1 h, expiry =
  `issued` + claim TTL. Proposer = `(epoch + turns) mod n`, a turn is 600 s.
- Signer: `<data>/hanzo/<network>/poai/journal` (fsynced before a signature leaves) holds one
  payload per epoch, claim and sequence number. It refuses a candidate that
  omits evidence it held before the cutoff, and takes no evidence for a signed
  epoch.
- Sender: `<data>/hanzo/<network>/poai/sender.key`, a separate ML-DSA-65 key with no balance.
- Chain RPC `POST /v1/chain/<alias>/rpc` (`hanzo`, `hanzo-testnet`):
  `poai_sign_anchor{candidate}`, `poai_compute{workload}`, `poai_unpaired{limit}`,
  `poai_info{}`, `poai_evidence{compute, node_key,compute_sig,usage,usage_sig}`,
  `poai_pair{leaf}`, `poai_status{epoch}`, `poai_sign{candidate}`.
- Cloud Usage Issuer (`chain/poai/src/issuer.rs`, `poai-ctl`): runs automatically
  inside `hanzod` where `<data>/hanzo/<network>/poai-issuer.{key,json}` exist,
  polling `poai_unpaired` across `HANZO_POAI_RPC_PEERS` (or LAN peers), matching
  real billed usage from Hanzo Cloud Datastore (`hanzo.cloud_usage`), signing v3
  `Usage` statements with ML-DSA-65, and broadcasting `poai_evidence`.

## KV failover: what the hooks need (29 Dec 2026 outage)

Every hook call ends on the local engine through its per-node ClusterIP. hanzod arrives at a pod from the node
VM's link (its own subnet), so a NetworkPolicy that omits it leaves every hook answering 502 and nothing can be
promoted. The log line now carries the hook's reason. A takeover needs a fresh position from a majority; with one
member unread the promotion names it in the log and in the fence record (`unread`). An engine that answers as
primary takes a lapsed lease only when no fresh member is ahead. A standby that cannot promote still counts as
ahead. A kv follower whose link is down is pointed at the holder again. KV replication is asynchronous:
`min-replicas-to-write 1` bounds replica lag (10 s) and does not wait for an acknowledgement.
