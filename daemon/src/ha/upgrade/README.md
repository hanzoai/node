# Ordered daemon upgrades

Use the administrator API at `/v1/ha/upgrade`. Inspect the current plan, lock,
membership, writer, live peers and installed digests with GET. A POST writes
a new plan revision. DELETE cancels the revision it read. Read the state
again after a conflict or timeout before deciding whether to retry.

## Before staging

The process that owns a guest may stop it when the daemon reloads. Verify
guest continuity independently using the [ownership checklist](../../cluster/external-owner.md).
The production installer holds direct SystemVm configurations, including
Linux auto-enable, and ambiguous ownership before staging and before swapping.
Keep manually launched guests on hold as well. This configuration check does
not inspect runtime adoption or guarantee an external supervisor is healthy.
A healthy consensus group alone cannot establish
that SQL is replicated or that a VM will survive a process exit.

Require native IAM release approval for the exact artifacts and verify each
signed digest in the release record. The coordinator checks pinned SHA-256
and executable version. It does not issue or authenticate a release approval.
Keep both rollback binaries and their verified digests available off-host.

## Build the first plan

Set a unique plan ID and version. Leave the top-level `artifacts` map empty.
Put the target map under `ordered.artifacts`. Each value contains an HTTPS
`url` and a lowercase 64-digit `sha256`. Supply exactly the targets in
`ordered.voters`. The ordered downloader sends no desktop bearer token.

When DGX is the elected writer, use this voter order and set
`ordered.through` to `van` for the first revision.

| Position | node_id | target |
| --- | --- | --- |
| 1 | van | linux-amd64 |
| 2 | evo | linux-amd64 |
| 3 | dgx | linux-arm64 |

Each voter must report its platform and installed digest for the current
plan revision and election term. Older coordinators cannot acknowledge this
contract. They see no top-level artifact to install. Bootstrap support on
each voter under a separately verified maintenance procedure.

## Canary and rollback

The coordinator rechecks the plan, lock, local binary, quorum, membership,
term and peer reports after download. The PG, KV and Git writer records
must be live on other enrolled nodes with over ten seconds remaining.
An absent or stale record blocks activation. This operation never transfers
those service leases. A separate verified handoff is required when the next
voter owns a protected service.

After Van, verify its actual binary digest, unchanged guest identity, healthy
writer leases, SQL fencing and replication, Kubernetes readiness and public
traffic. Only then submit a fresh revision through Evo and repeat the checks.
Advance through DGX last while it remains the elected writer. If the writer
or membership changes, stop and review the new order.

On failure, cancel and confirm the committed cancellation. A cancellation
prevents subsequent turns. It cannot reverse an already installed binary.
Keep healthy peers running and requalify the affected node against the
previous signed release. Recovery requires the same ownership and quorum
checks. Use a new plan ID after investigating a failed artifact.
