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

An absent owner preserves the existing local behavior, including automatic
discovery. A blank, unknown or conflicting owner profile blocks local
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
