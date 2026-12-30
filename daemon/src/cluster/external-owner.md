# External K3s VM ownership

This interlock only disables local control. It cannot transfer a running
guest, install a supervisor, keep a direct child alive, verify an external
unit or establish Kubernetes readiness. Keep the current owner while
guest interruption is forbidden.

## Configuration

Each daemon reads the following process settings once at cluster creation.

| Setting | External profile |
| --- | --- |
| `HANZO_K3S_VM_OWNER` | Exactly `external` |
| `HANZO_K3S_VM` | Exactly `0` |
| `HANZO_K3S_VM_ENABLED` | Absent or exactly `0` |

On Linux, with the owner variable absent, the daemon checks only the
metadata of the two fixed files below at cluster construction. Either file,
an ambiguous lookup, or a symlink in place of the Hanzo directory reserves
control. This prevents a daemon rollback that drops the environment from
silently resuming direct ownership. A missing directory or a searchable
directory with neither file preserves local behavior, including automatic
discovery. Other platforms retain the original environment-only check.

Provision these files **only during a separately approved offline handoff**
after all local owners and respawn paths have stopped. Both daemon releases
must see the same immutable directory in their mount namespaces. A daemon
already running before provisioning cannot detect this reservation.
A hold is never a reason to delete either file. On an unexpected hold check
the daemon user's directory search permission, mount view, and both file
names. Restore the intended external profile if that owner is still needed.
An approved return to local control must first establish verified clean
guest shutdown, exclusive resource release, and disabled external launch
and recovery, then retire both files through the provisioning authority
while offline. Reconcile the selected profile on the next daemon start.

A blank, unknown or conflicting owner profile blocks local
control and reports an invalid configuration. The rest of hanzod, including
lease and fencing work, continues. Setting only `HANZO_K3S_VM=0` does not
block explicit launches. Keep VM launch settings out of this daemon and
disable competing managers and automation separately.

External and invalid profiles skip direct VM startup and vm-node
reconciliation. Both cluster API aliases reject up, restart and down with
409 except for starting tasksd alone. Shutdown still cleans up its own
tasksd. The lifecycle supervisor, explicit recovery, runtime mutation,
environment, service, application and sandbox changes and reset are held.
Read-only inventory remains available. Cluster status is unverified, the
worker does not advertise K3s readiness and lifecycle inventory may be stale.
This covers only these daemon controllers. It provides no exclusion against
independent processes, external tools, scripts or another daemon.

## Qualification before a separately approved maintenance window

1. Qualify an independent service under the **same dedicated service UID**,
   with its own lifecycle and cgroup. Preserve the exact pinned VM binary,
   launch contract, stdio owner, memory admission ledger and exclusive lock,
   disk and mount identities, networking, native Pure-PQ transport, guest
   accounting, boot, readiness and graceful shutdown. Rehearse manager
   failure, cold recovery and restart races on disposable infrastructure.
2. Verify survivor quorum, advancing leases, writer handoffs, recoverable
   storage and a clean drain under disruption budgets. A direct SystemVm
   must shut down cleanly once. Do not start a replacement until the old
   owner and any respawn path are gone and all resources are released.
   On ambiguous ownership, stop. Do not detach, reparent or spoof a unit.
3. Verify this profile on **both** daemon releases before starting the
   independent owner. Require one supervised guest, stable disk identities,
   fresh boot evidence, advancing Node Lease, API readiness, storage,
   quorum and healthy renewals. For a subsequent daemon-only restart prove
   the external unit invocation, PID and start time, guest boot ID and Node UID
   remain unchanged. Verify datastore continuity independently.
4. Roll back the daemon only to a qualified release honoring this profile.
   Losing the owner setting or using an older binary can restore automatic
   launches. Returning to direct ownership requires a separate quiesced
   handoff, confirmed exclusive release and recovery of all committed writes.

## Offline ownership rehearsal

The Linux test-only module `owner/proof.rs` exercises a proposed admission
protocol. Production checks presence only, never the contents. Run
`cargo test --locked --offline -j2 -p hanzod --lib cluster::owner::` as an
unprivileged user. Tests use a private temporary root, synthetic VM inputs
and manager observations, and a separate process holding real kernel locks.

The proposed provisioning authority owns a fixed read-only digest file
`/etc/hanzo/k3s-owner.sha256` and a separate empty read-only
`/etc/hanzo/k3s-supervisor.lock`. Never replace either inode during operation.
The rehearsal uses the `hanzo-system-vm-owner-v2` digest. It binds the
service UID, VM home, memory ledger path, approved VM binary, forward and
rollback daemon digests, guarded SystemVm arguments and boot settings, and
existing persistent root device, inode and exact size. The first argument
is `--require-existing-persist=DEV:INO` from the checked file, before
`run`. A v1 pin covers different arguments and cannot qualify. Never retry
with the unguarded form. Local daemon conflict detection recognizes both
prefix spellings, but process discovery alone cannot exclude a second owner.
The pin alone does not verify the binary, guest payload, every mount or disk.

The matching Linux VM CLI must support the existing-only mode. It requires
an absolute VM home, a working directory without `vm.json`, a direct root
disk, its lock sidecar and current guest-generation stamp, and continuous
descriptor locks through attachment. The identity and size are pinned.
The guest can still write the disk. Secondary disks and archive-required
storage are incompatible. Stop if either is required. Never remove a data
disk from the plan to pass this check. The rehearsal rejects extra disks
and leaves sidecar, stamp and storage checks to the VMM.

The guarded daemon would hold a nonblocking flock and a PID-visible record
lock on the pin. Keep this inode dedicated. POSIX record locks are released
when that process closes **any** descriptor for the same file. An independent
supervisor must hold the second flock for its lifetime. Require a trusted
manager to confirm the same UID, approved executable, active daemon PID,
invocation and all competing units permanently masked, inactive and dead.
Missing evidence or disagreement denies admission. Recheck before every
launch. A change of daemon invalidates the previous launch evidence. The test
replaces the observer twice with separate unprivileged child processes.
The supervisor keeps the same lock and disk descriptors across both changes.
An offline rebind requires a fresh PID and invocation, repeats every check
and refuses to substitute a new disk, lock or pin. The child processes
exercise actual kernel lock ownership. Unit observations and release digests
are synthetic. No guest runs in this test. A running guest must remain with
its existing owner during daemon changes.

The test-only continuity check in `owner/proof/continuity.rs` requires a
baseline pair of fresh, advancing Node lease observations bound to the
original daemon invocation. Forward and rollback each require a subsequent
observation under the new daemon before the old lease interval expires.
The independently supervised VM must retain its parent and stdio owner,
supervisor invocation, process start, boot ID and Node UID. Unknown unit
separation or a direct guest is a hold even with fresh leases. These samples
assume a trusted common clock and a manager that proves disjoint cgroups
and independent lifecycles. The rehearsal supplies synthetic observations.
Neither this check nor a successful daemon rebind proves that the guest
served continuously between samples or that its data is replicated.

A real manager adapter, authenticated binary and payload verification,
same-UID shared memory admission, identity checks for every attachment,
a pinned existing-only disk open through the VMM and an independent
shutdown rehearsal remain prerequisites. No approval to launch follows
from these tests.

## Native boot prerequisites for an independent owner

An external control hold supplies no guest boot configuration. The managed
`vm_node` path accepts only HTTP(S) IPv4 datastore endpoints in
`vm_node/config.rs`, seeds six tuning keys in `vm_node/render.rs`, and starts
K3s in `vm_node/boot.sh`. Do not switch a native deployment to that path.
Before considering a new owner, independently verify all three transports
against the approved guest and host binaries in an isolated rehearsal.

* Use the K3s `pkg/datastore/quasarzap` driver with one `zap+pq://` scheme
  followed by its comma-separated Quasar authorities, authenticated TLS
  1.3 peer names and a verified trust chain. Prove actual registry progress
  on the correct Quasar cluster and fail closed on an unavailable endpoint.
* Prove the guest bootstrap `K3S_BOOTSTRAP_ZAP_SOCKET` on its reserved
  `vsock://2:PORT` and the matching host `HANZO_HA_BOOTSTRAP_ZAP_SOCKET`
  forwarding path. The two service identities have separate private
  `K3S_BOOTSTRAP_ZAP_TLS_DIR` and `HANZO_HA_BOOTSTRAP_ZAP_TLS_DIR`.
  Verify ML-KEM-1024 and ML-DSA-65 with the native bootstrap implementations
  in K3s `pkg/cluster/bootstrapzap/tls.go` and node `ha/bootstrap_zap.rs`.
  Reject hybrid negotiation. Bootstrap alone cannot serve registry traffic.
* Validate the approved guest-local `zap+unix://` CRI socket and runtime
  with K3s `pkg/agent/hanzovm`, including image and container operations,
  accounting, log continuity, mounted data, workload identity and firewall.
  Repeat after a daemon-only roll and rollback with unchanged guest boot ID,
  disk identities, independent unit invocation, Node UID and advancing lease.

Keep credentials out of arguments, proof files, seeds, logs and test records.
Do not migrate a guest with secondary storage using the root-only rehearsal.

## Extra capacity before any owner transition

The existing direct owner cannot transfer a running guest. At `e799751bf`,
`sync::schedule_self_reload` sends SIGTERM under systemd. Main then calls
`table.stop_all()`, the cluster subsystem calls `down`, and SystemVm owns
both the child's stdio and its kill-on-drop handle. A different service
cannot keep that guest alive through this sequence. A standby host can
protect application availability during future maintenance but cannot
preserve a guest being stopped.

1. Keep Van, Evo and DGX on their present owners. Under the no-interruption
   requirement hold all three restarts. Check `GET /v1/ha/members` and
   `GET /v1/ha` on each member through approved monitoring. Record member
   and live sets, term, writer, revision and lease progress. Freeze on
   disagreement, churn or a pending rollout. Do not queue a plan for a
   single host. The coordinator sorts followers by ID before the writer,
   so with DGX writing, Evo precedes Van.
2. Qualify a spare as a **non-voting worker**, with its own machine and
   guest identity, fresh Node name and UID, independent storage, IP, tap,
   admission budget and supervisor. Neither an Isis nor a Ra consensus
   vote is a substitute for workload capacity. Before any launch require
   an audited match of manager invocation, service UID, executable, cgroup,
   open disk and lock identities and the full VM inventory. An orphan,
   mixed owner, duplicate identifier, competing autostart or incomplete
   inventory holds the operation. Require a qualified independent
   supervisor and the native boot checks above. This release does not
   supply that supervisor.
3. In a separate disposable environment rehearse forward and rollback
   daemon changes on the spare. Preserve owner and guest identity through
   both, with lease and write progress, working ingress, resource
   accounting and no disk replacement. A failed check keeps the spare
   unscheduled and every direct owner untouched. Before relying on the
   spare, independently verify selectors, disruption budgets, volumes,
   replicas, fences and spare capacity under loss of the next host.
4. Only if a **separate** change permits stopping a guest, plan one drained
   host at a time. Re-identify current writers on every step. For Van,
   prove KV handoff and the previous SQL copy's fence. For Evo, prove Git
   failover and repository durability. For DGX, prove synchronous SQL
   replication with replay progress, handoff and single-writer fencing.
   Preserve local authoritative data and prove the new owner's recovery
   before proceeding. A failed recovery holds the fleet. Never bring the
   old owner up against an attached disk or a stale copy.

## Membership and rollback holds

`POST /v1/ha/members` cannot safely add two voters to a live three-voter
group. Van and Evo form an old majority while DGX, Isis and Ra can form a
disjoint new majority. One ordinary CAS under the old rules cannot commit
both views. Even adjacent membership changes are held. A private pristine
standalone seed is for an empty, previously unused journal only. It seals
the single-member path before writing the voter pin. A lost reply requires
journal inspection before recovery. A seeded journal requires the matching
cohort with authenticated Pure-PQ transport at restart. Never use a fresh
seed, remove the pin or revert to a singleton to recover an existing fleet.
Before upgrading an older deployment with a persisted membership key,
verify its canonical peer IDs and addresses match the configured cohort.
Local dial overrides do not change the pinned addresses. A release that
does not honor the seal cannot be a rollback for a seeded store.

A future serial transition would first replicate Isis as a non-voting
learner. Require verified matching journal history and a durable common
watermark, then persist and replay a joint configuration before finalizing
four voters. Writes, read barriers, promotion, compaction and recovery must
honor the old and new majorities throughout transition. Only after every
member confirms the final epoch may Ra follow the same procedure. Any
timeout, partial delivery or ambiguous commit must keep the most restrictive
durable fence and require reconciliation. Current peer messages have no
joint epoch or durable learner acknowledgement, so this path stays disabled.

Before the first addition prove actual engine placement. The promotion
coordinator takes its member set from Quasar. Four and five voters both
require three fresh, ready engine positions. With engines only on the
original three hosts, one host loss leaves two positions and promotion
must stop even if Quasar still has quorum. Qualify the necessary additional
replicas, reseeding and acknowledgement rules before any transition.

## Independent release checks

Use the [isolated interoperability script](../../../scripts/check-ha-interop.sh)
in Hanzo Factory with the candidate artifacts. Require the existing service
SLOs over the full rollout observation window, including error rate,
latency, advancing revisions and uninterrupted lease renewal. Missing
or stale measurements hold the operation. Quorum alone cannot establish
service health, engine freshness, or VM ownership. Check every member's
cohort, quorum and reported plan before and after each step. Hold on
any disagreement, error phase, missing voter or inadequate engine
promotion coverage. The turn evaluator checks voters and plan readiness
only. It does not collect workload SLOs or authorize a guest restart.

To reproduce the offline voter and engine loss matrix, run
`cargo test --release --locked --offline -p hanzod --test ha_serial_membership`.
It enumerates every vote and host loss subset for the proposed cohorts
with equal, acknowledged engine history and a common timeline. It cannot
prove actual engine synchronization or make a live transition safe.

## Linux daemon cutover decision

Review the running release first. The incoming daemon cannot change the
shutdown path of the process it replaces. Resolve the following from
approved read-only supervisor and deployment evidence. Do not record
environment contents, command lines, credentials or VM payloads.

| Evidence | Decision |
| --- | --- |
| Direct SystemVm parent, shared service cgroup, or hanzod owns the VMM control pipes | Hold. A daemon replacement can stop the guest even if the other voters stay available. |
| Manager metadata only, unknown pipe owner, mixed lifecycle, or unverified launch paths | Hold. Neither a matching PID nor an installed unit proves supervision. |
| Verified independent owner and cgroup, but registry or bootstrap depends on the local daemon | Hold until a disposable rehearsal proves the required service continuity during a daemon outage. |
| Independent ownership and continuity proven for both releases | Eligible for the separate quorum, placement, fencing and rollout checks above. |

For the direct owner at node revision `e799751bf` the paths are cumulative:

* With effective `KillMode=control-group`, systemd can terminate the VMM
  with its unit. The example renderer in `service.rs` cannot establish
  the effective manager configuration on an installed host.
* Even with `KillMode=process`, `sync::schedule_self_reload` under systemd
  requests a graceful termination. Main stops embedded HA and the subsystem
  table. The cluster stop handler calls `down`, which stops SystemVm.
  Its supervisor explicitly stops the boot process and requests shutdown.
* `system_vm.rs` also owns a Tokio kill-on-drop child and two stdio pipes.
  Dropping that handle can kill the child. Independently, the native
  stdio implementation at VM revision `18a1cb80` exits its input loop on
  EOF and stops the sandbox (`crates/vm-cli/src/stdio.rs`). Losing that
  connection is not an ownership transfer. Forced exit is unsafe too.

The independent unit renderer in `service.rs` only describes a possible
new service. Its default arguments do not implement the existing-only
disk contract or the admission proofs above. Avoid coupling future
rollback to an automatically updated VMM path. `sync::apply_now` defers
the `hanzod` artifact when HA-gated, but that check does not reserve
other component paths. Verify independent immutable executable placement
and digest retention through both daemon turns, including cold recovery.

## Rehearsing active callers before a Van canary

The test-only `owner/proof/continuity/callers.rs` models an independent
worker's two baseline observations, then its observer upgrade and rollback.
It requires a distinct observer invocation at each replacement, the same
worker, Pod UID, container and open client stream, one completion per
interval with another request outstanding, zero errors and advancing
Quasar revisions. It models DGX retaining its direct daemon, guest boot
and SQL writer epoch with advancing renewals. The synthetic lease is
30 seconds with over 10 seconds remaining at each sample. These fixtures
are not measurements and cannot authorize a change.

For a separate isolated integration rehearsal use a disposable worker
with its own disk, a test-only SQL writer and synthetic records. Record
each request start, completion and deadline on the client, without retry,
on a long-lived stream and independently on fresh connections. Include
quorum reads and fresh native IAM verification during the observer gap.
Check for missing sequence numbers, reconnects and traffic gaps, even
if sampled Node leases advance. Repeat on rollback without changing the
supervisor. Require actual disruption budgets, service latency and
independent engine progress evidence separately. Never use a production
volume or rely on the live DGX writer for a rehearsal.

This exercise assumes the independent owner already exists. It cannot
convert a direct child. The legacy alphabetical coordinator described
above cannot stage Van first with DGX writing. The
[ordered protocol](../ha/upgrade/README.md) requires support and current
reports from every voter before its Van-only first revision. Neither
protocol can bootstrap independent ownership on a running direct guest.

## Exercising real Linux process ownership offline

Run [the subprocess rehearsal](../../../scripts/check-owner-continuity.sh)
as an unprivileged user from a delegated cgroup v2 user scope with Rust,
Bash and GNU coreutils. It needs a writable temporary directory that
permits execution. It accepts no arguments. Never run it under a production
unit. If the user scope cannot create child groups, use a disposable test
host. Do not change a service's delegation or kill policy to run this test.

The rehearsal compiles two small Rust programs from the same fixture.
Four existing continuity tests exercise synthetic service and lease records.
The Linux exercise creates two sibling groups under the caller's own scope
and places only freshly spawned children in them. A supervisor owns the
worker's input and output pipes. The observer stops, starts the other build,
then stops and starts the original build again. A request stays open over
each replacement. The worker answers on the same stream during both
observer gaps. A changed executable digest, incorrect parent, shared group
or incorrect pipe owner fails verification. Both temporary group removals
are checked before success.

PID, start ticks, executable digests, group membership, pipe identity and
stream progress are real observations of these disposable processes.
The model substitutes process identities for manager invocations and boot
IDs, a fixed fixture Node ID and local heartbeats for a lease. It supplies
no systemd, VM, K3s, SQL, Quasar or production availability evidence.

## First cold handoff and service continuity

A first cold handoff necessarily changes the guest boot ID. Hold it while
the requirement is uninterrupted **guest** operation. The following
topology targets uninterrupted **application** service during a separately
authorized maintenance window. It is a qualification plan. The current
release has no qualified production supervisor.

| Participant | Required state during a Van handoff |
| --- | --- |
| DGX | Retain the original VM and its healthy fenced SQL writer. Require new acknowledged commits and uninterrupted lease renewal on one epoch. |
| Evo | Retain its original VM and healthy Git writer. Verify independent repository durability and keep isolated SQL recovery data fenced. |
| Standby worker | Separate capacity with a qualified independent guest, new Node identity and storage. Carry evacuated services after end-to-end checks. No new Quasar vote. |
| Van | Leave all writer roles before the drain. Keep the old SQL copy fenced. Permit one cold shutdown only after its replacement capacity is serving. |

1. Re-read the actual assignments. On any difference, re-evaluate the
   topology. Verify the surviving voter majority and independent fresh
   engine positions required for promotion. An offline replay or stale
   standby cannot fill a missing engine position. Verify actual compatible
   replication, single-writer fencing and recovery after a lost host.
   Require PG, KV and Git leases on other enrolled voters with more than
   ten seconds remaining and continuing renewal. Keep membership fixed.
2. Qualify a spare through a complete rollback rehearsal with disposable
   data. Verify native registry, bootstrap, CRI, IAM and routing while its
   daemon is absent. Rehearse failure of the independent supervisor too.
   Pin the entire approved launch inventory, including all writable and
   read-only shares, boot options, disk identities, both daemon releases
   and the VMM resolved behind any launcher. An offline mount check and a
   descriptor-backed inode test cannot qualify share attachment at boot
   or snapshot restore. Hold until those paths preserve the pinned
   descriptors or otherwise prove the same identities through all opens.
3. Move eligible workloads one at a time, respecting disruption budgets
   and local volume placement. Confirm actual clients succeed on surviving
   paths with no errors or stalls and advancing writes. Leave Van running
   if any workload, credential refresh, ingress or datastore still needs it.
4. At the approved stop, prevent competing starts and drain the old
   supervisor cleanly. Check shutdown and exclusive release of disks,
   locks, sockets, tap and memory accounting. Only then provision the
   immutable ownership reservation and matching external profile for
   both observer builds. Verify the new independent supervisor starts
   exactly one guest and acquires every required resource. Validate the
   fresh boot, storage, Node lease and SQL fence before routing traffic.
5. Establish two fresh baseline observations. From this point the guest
   and supervisor must stay unchanged across observer upgrade and rollback.
   If an observer fails, keep the independent owner and restore only the
   qualified external observer. If guest recovery fails, keep the workload
   on the survivors and Van out of service. Returning to direct ownership
   needs a separate cold handoff with verified resource release and data
   reconciliation. Do not start the old daemon on a live external guest.

The first handoff cannot rely on a submitted upgrade plan. After each
voter supports the ordered protocol and its recovery path is proven,
recheck voter reports, protected leases and service health before a
Van-only plan. A successful Van turn never authorizes Evo or DGX.
