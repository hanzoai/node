#!/usr/bin/env bash
# Roll a three-member group from the hanzod built at a commit to the one in this
# checkout, one member at a time, with lease clients writing throughout.
set -euo pipefail

old=${1:?usage: roll.sh <commit the fleet runs>}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
# shellcheck source=cargo-env.sh
. "$here/cargo-env.sh" ""
# One target directory for both, so the dependencies they share build once.
export CARGO_TARGET_DIR="$root/target"

roll=$root/target/roll
rm -rf "$roll"; mkdir -p "$roll/old" "$roll/new"
git worktree prune
git worktree add --force --detach "$roll/src" "$old"
(cd "$roll/src" && cargo build --profile ci --locked -p hanzod --bin hanzod)
cp target/ci/hanzod "$roll/old/hanzod"
cargo build --profile ci --locked -p hanzod --bin hanzod
cp target/ci/hanzod "$roll/new/hanzod"

echo "old $(git rev-parse "$old") $("$roll/old/hanzod" --version 2>&1 | head -1)"
echo "new $(git rev-parse HEAD) $("$roll/new/hanzod" --version 2>&1 | head -1)"
if cmp -s "$roll/old/hanzod" "$roll/new/hanzod"; then
  echo "::error::both binaries are the same build"; exit 1
fi

cargo test --profile ci --locked -p hanzod --lib -- --ignored --exact --nocapture \
  ha::roll_tests::a_group_keeps_its_leases_while_it_is_upgraded_one_member_at_a_time
