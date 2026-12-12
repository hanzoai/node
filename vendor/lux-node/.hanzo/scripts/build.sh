#!/usr/bin/env bash
# Build luxd for the architecture of THIS machine, prove it runs, and write
# dist/<arch>/: a tarball and its checksum. Nothing is cross-compiled.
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
[ -z "$(git status --porcelain)" ] || { echo "::error::dirty checkout"; git status --short; exit 1; }

out=$root/dist/$want
rm -rf "$out"; mkdir -p "$out"
# shellcheck source=cargo-env.sh
. "$here/cargo-env.sh"

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=/src"
export CARGO_INCREMENTAL=0

cargo build --release --locked --bin luxd
test -s target/release/luxd
./target/release/luxd --version

asset=luxd-linux-$want.tar.gz
# Fixed owner, order and mtime: the same tree always packs to the same bytes.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -czf "$out/$asset" -C target/release luxd
(cd "$out" && sha256sum "$asset" > "$asset.sha256")
cat "$out/$asset.sha256"
