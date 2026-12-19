#!/usr/bin/env bash
# Build hanzod and hanzo-chain for the architecture of THIS machine, prove the
# result runs, and write dist/<arch>/: tarballs, checksums, SBOMs, provenance and
# (when a signing key is present) detached signatures. Nothing is cross-compiled.
set -euo pipefail

want=${1:?usage: build.sh amd64|arm64}
case "$(uname -m)" in
  x86_64|amd64)  have=amd64 ;;
  aarch64|arm64) have=arm64 ;;
  *) echo "::error::unsupported machine $(uname -m)"; exit 1 ;;
esac
[ "$have" = "$want" ] || { echo "::error::asked for $want on a $have runner; refusing to cross-build"; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
sha=${GITHUB_SHA:?}
[ "$(git rev-parse HEAD)" = "$sha" ] || { echo "::error::checkout is not $sha"; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "::error::dirty checkout"; git status --short; exit 1; }

out=$root/dist/$want
rm -rf "$out"; mkdir -p "$out"

# shellcheck source=cargo-env.sh
. "$here/cargo-env.sh"

# Reproducibility inputs, recorded in the provenance below.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=/src"
export CARGO_INCREMENTAL=0

export HANZO_NODE_REVISION="$(git rev-parse HEAD)"
cargo build --release --locked -p hanzod --bin hanzod -p hanzo-chain --bin hanzo-chain

ver=$(./target/release/hanzod --version 2>&1)
echo "hanzod --version: $ver"
case "$ver" in *hanzod*) ;; *) echo "::error::hanzod --version lacks 'hanzod': $ver"; exit 1 ;; esac
case "$ver" in *chain=embedded*) ;; *) echo "::error::hanzod --version lacks 'chain=embedded': $ver"; exit 1 ;; esac
case "$ver" in *--committee*|*"no validators"*) echo "::error::hanzod is the legacy validator: $ver"; exit 1 ;; esac

bash "$here/smoke.sh" ./target/release/hanzo-chain

for bin in hanzod hanzo-chain; do
  asset=$bin-linux-$want.tar.gz
  # Fixed owner, order and mtime: the same tree always packs to the same bytes.
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
      -czf "$out/$asset" -C target/release "$bin"
  (cd "$out" && sha256sum "$asset" > "$asset.sha256")
done

# SBOM: CycloneDX, one per shipped binary, from the locked dependency graph.
tools=${HANZO_CI_TOOLS:-$HOME/.cache/hanzo-ci/tools}
cdx=0.5.10
if ! "$tools/bin/cargo-cyclonedx" --version 2>/dev/null | grep -q "$cdx"; then
  cargo install cargo-cyclonedx --version "$cdx" --locked --root "$tools"
fi
PATH="$tools/bin:$PATH" cargo cyclonedx --format json --spec-version 1.5 \
  --manifest-path "$root/Cargo.toml" >/dev/null
cp daemon/hanzod.cdx.json  "$out/hanzod-linux-$want.cdx.json"
cp chain/hanzo-chain.cdx.json "$out/hanzo-chain-linux-$want.cdx.json"
git clean -fq -- '*.cdx.json'
if git status --porcelain --untracked-files=all | grep -qv '^?? dist/'; then
  echo "::error::build dirtied the tree"; git status --short; exit 1
fi

bash "$here/provenance.sh" "$want" "$out"
bash "$here/sign.sh" "$out"

(cd "$out" && sha256sum -- * > SHA256SUMS.tmp && mv SHA256SUMS.tmp "SHA256SUMS-$want")
echo "== artifacts for linux-$want @ $sha"
cat "$out/SHA256SUMS-$want"
