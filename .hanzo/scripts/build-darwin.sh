#!/usr/bin/env bash
# Cross-build hanzod for macOS (arm64 or amd64) on a Linux runner and write
# dist/darwin-<arch>/: tarball, checksum, SBOM, provenance and (when a signing key
# is present) detached signatures. Zig is the C toolchain and a pinned macOS SDK
# supplies the frameworks Zig does not ship (SDKROOT). The binary cannot run on
# this host, so nothing is smoke-tested here: the same commit's native builds ran
# the same tests, and a Mach-O header check stands in for a launch.
set -euo pipefail

arch=${1:-arm64}
case "$arch" in
  arm64)
    target=aarch64-apple-darwin
    # Mach-O 64-bit little-endian magic (cf fa ed fe), CPU type arm64 (0c 00 00 01).
    macho_magic=cffaedfe0c000001
    ;;
  amd64)
    target=x86_64-apple-darwin
    # Mach-O 64-bit little-endian magic (cf fa ed fe), CPU type x86_64 (07 00 00 01).
    macho_magic=cffaedfe07000001
    ;;
  *)
    echo "::error::usage: build-darwin.sh [arm64|amd64] (got: $arch)"
    exit 1
    ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
sha=${GITHUB_SHA:?}
: "${SDKROOT:?SDKROOT must name the pinned macOS SDK}"
[ "$(git rev-parse HEAD)" = "$sha" ] || { echo "::error::checkout is not $sha"; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "::error::dirty checkout"; git status --short; exit 1; }

out=$root/dist/darwin-$arch
rm -rf "$out"; mkdir -p "$out"

# shellcheck source=cargo-env.sh
. "$here/cargo-env.sh"

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=/src"
export CARGO_INCREMENTAL=0

command -v rustup >/dev/null || { echo "::error::rustup is required to add the $target standard library"; exit 1; }
rustup target add "$target"
cargo zigbuild --release --locked --target "$target" -p hanzod --bin hanzod

bin=target/$target/release/hanzod
test -f "$bin"
[ "$(head -c 8 "$bin" | od -An -tx1 | tr -d ' \n')" = "$macho_magic" ] \
  || { echo "::error::$bin is not a $arch Mach-O executable"; exit 1; }

asset=hanzod-darwin-$arch.tar.gz
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -czf "$out/$asset" -C "target/$target/release" hanzod
(cd "$out" && sha256sum "$asset" > "$asset.sha256")

tools=${HANZO_CI_TOOLS:-$HOME/.cache/hanzo-ci/tools}
cdx=0.5.10
if ! "$tools/bin/cargo-cyclonedx" --version 2>/dev/null | grep -q "$cdx"; then
  cargo install cargo-cyclonedx --version "$cdx" --locked --root "$tools"
fi
PATH="$tools/bin:$PATH" cargo cyclonedx --format json --spec-version 1.5 \
  --manifest-path "$root/Cargo.toml" >/dev/null
cp daemon/hanzod.cdx.json "$out/hanzod-darwin-$arch.cdx.json"
git clean -fq -- '*.cdx.json'
if git status --porcelain --untracked-files=all | grep -qv '^?? dist/'; then
  echo "::error::build dirtied the tree"; git status --short; exit 1
fi

bash "$here/provenance.sh" "darwin-$arch" "$out" "cargo zigbuild --release --locked --target $target -p hanzod --bin hanzod"
bash "$here/sign.sh" "$out"

(cd "$out" && sha256sum -- * > SHA256SUMS.tmp && mv SHA256SUMS.tmp "SHA256SUMS-darwin-$arch")
echo "== artifacts for darwin-$arch @ $sha"
cat "$out/SHA256SUMS-darwin-$arch"
