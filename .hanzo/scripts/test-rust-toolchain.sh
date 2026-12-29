#!/usr/bin/env bash
# Offline checks for mixed runner generations. The actual compiler is exercised
# by the gate and each release job immediately after toolchain selection.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=rust-toolchain.sh
. "$here/rust-toolchain.sh"
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rust-check.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export RUNNER_TEMP="$work"
bad() { echo "toolchain check failed: $*" >&2; exit 1; }
host_arch=x86_64-unknown-linux-gnu
version_rustc=1.100.1
version_cargo=1.100.1
rustc() {
  case $1 in
    -V) echo "rustc $version_rustc (test)" ;;
    -vV) echo "host: $host_arch" ;;
    --print) echo "$work/$4" ;;
    *) return 1 ;;
  esac
}
cargo() { echo "cargo $version_cargo (test)"; }
curl() {
  # Force a mismatched response. Extraction must never start.
  : >"$work/download-attempt"
  printf 'corrupt\n' >"${!#}"
}
tar() { : >"$work/unpacked"; return 1; }

mkdir "$work/$host_arch"
touch "$work/$host_arch/libstd-synthetic.rlib"
ready() { node_rust_ready 1.100.1 "$host_arch" "${1:-$host_arch}"; }
ready || bad "pinned native toolchain was rejected"
if version_rustc=1.89.0 ready; then bad "accepted stale rustc"; fi
if version_cargo=1.89.0 ready; then bad "accepted stale cargo"; fi
if ready aarch64-apple-darwin; then bad "accepted absent target"; fi
mkdir "$work/aarch64-apple-darwin"
touch "$work/aarch64-apple-darwin/libstd-synthetic.rlib"
ready aarch64-apple-darwin || bad "preinstalled target was rejected"
if node_rust_toolchain unknown 2>/dev/null; then bad "accepted unknown target"; fi
[[ ! -f $work/download-attempt ]] || bad "downloaded before validating target"
if version_rustc=1.89.0 node_rust_toolchain >"$work/result" 2>&1; then
  bad "accepted corrupt download"
fi
[[ -f $work/download-attempt && ! -f $work/unpacked ]] || bad "bad verification order"
# Test a failing compiler and a successful compiler with a broken loader.
if RUSTC=/bin/false node_rust_link_check 2>/dev/null; then bad "ignored a link error"; fi
cat >"$work/fake-rustc" <<'FAKE'
#!/usr/bin/env bash
set -eu
[[ $1 == --crate-name && $2 == node_link_check && $3 == -o && $5 == - ]]
grep -q '^fn main() {}$'
printf '#!/usr/bin/env bash\nexit %d\n' "$SMOKE_RESULT" >"$4"
chmod 700 "$4"
FAKE
chmod 700 "$work/fake-rustc"
if RUSTC="$work/fake-rustc" SMOKE_RESULT=127 node_rust_link_check; then bad "ignored a loader error"; fi
RUSTC="$work/fake-rustc" SMOKE_RESULT=0 node_rust_link_check || bad "rejected a working host linker"
if compgen -G "$work/node-link.*" >/dev/null; then bad "left smoke-test files"; fi
echo "Rust version, native and cross libraries, host linking and archive rejection passed"
