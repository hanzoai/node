# Node source CI and release hold

Factory runs the gate on pushes to main, pull requests, matching version
tags and manual dispatch. Checkout uses the normal Factory read-only job
context and does not persist credentials. Run only on clean, unprivileged,
ephemeral workers. The administrator must keep release secrets, reusable
credentials, signing agents, host sockets and storage mounts out of all
source jobs, including forks. No workflow setting can remove an out-of-band
runner mount or protect an organization secret from a rewritten workflow.
The checks do not confer release authority.

Linux amd64 and arm64 each build natively, verify daemon identity and
exercise the local chain RPC smoke test. Darwin amd64 and arm64 and
Windows amd64 cross-build on Linux with pinned tools and executable header
checks. Windows remains advisory pending the existing vendor portability
work. Local packages retain hashes, SBOMs and diagnostic provenance. They
are marked UNSIGNED, remain on the ephemeral worker and must never ship.

## Why a version tag fails

The release job refuses version tags after source checks. The previous
signing and upload commands refuse all invocations, including draft
creation and finalization. No public release, registry, mirror, latest
pointer or daemon rollout is produced by this pipeline.

Keep this hold until an independently reviewed native IAM producer for
the approved Hanzo organization and node repository exists. It must bind
the protected ref and exact commit, approved immutable workflow, current
job and attempt, and successful mandatory checks to a short-lived
workload identity. Require independent digest verification of the intended
architecture set, signed provenance and artifacts from a protected signer
and verification before any publication. Private signing material and
storage authorization belong outside source builds. A tag, unsigned SBOM,
checksum or successful test suite alone cannot approve publication.
A future publisher must fail on missing assets, signatures or authorization.
Deployment and rollback still require separate quorum and guest ownership
review.

## Offline validation

From this repository, set GIT_SOURCE to a reviewed local checkout of
Hanzo Git with its pinned Go dependencies already cached. The parser check
does not fetch source or execute the workflow.

```bash
root=$(pwd -P)
(
  cd "$GIT_SOURCE" || exit 1
  GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOAUTH=off \
    go run -mod=readonly "$root/.hanzo/scripts/check-workflow.go" "$root/.hanzo/workflows/cicd.yml"
)
for script in .hanzo/scripts/*.sh; do bash -n "$script" || exit 1; done
bash .hanzo/scripts/test-rust-toolchain.sh
```
