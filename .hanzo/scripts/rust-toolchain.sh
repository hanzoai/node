# shellcheck shell=bash
# Factory images with the pinned toolchain take the fast path. During a
# rolling replacement an older image can still claim a job. Unpack only the
# verified components that job needs, in its own private temporary directory.
node_rust_dist_sha256=$(realpath "$(dirname "${BASH_SOURCE[0]}")/rust-dist.sha256") || return 1

node_rust_ready() {
  local version=$1 host=$2 target=$3 triplet libs
  [[ $(rustc -V 2>/dev/null) == "rustc $version "* ]] || return 1
  [[ $(cargo -V 2>/dev/null) == "cargo $version "* ]] || return 1
  [[ $(rustc -vV | awk '$1 == "host:" {print $2}') == "$host" ]] || return 1
  for triplet in "$host" "$target"; do
    libs=$(rustc --print target-libdir --target "$triplet") || return 1
    compgen -G "$libs/libstd-*.rlib" >/dev/null || return 1
  done
}

node_rust_unpack() {
  local name=$1 target=$2 component=$1 file digest
  [[ $name != rust-std ]] || component=rust-std-$target
  file=$name-$version-$target.tar.xz
  digest=$(awk -v f="$file" '$2 == f { print $1 }' "$node_rust_dist_sha256") || return 1
  [[ $digest =~ ^[a-f0-9]{64}$ ]] || return 1
  curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 15 --max-time 300 --retry 3 \
    "https://static.rust-lang.org/dist/2026-11-27/$file" -o "$prefix/$file" || return 1
  (cd "$prefix" && printf '%s  %s\n' "$digest" "$file" | sha256sum -c - &&
    tar -xJf "$file" --strip-components=2 "${file%.tar.xz}/$component" &&
    rm -f "$file")
}

# Scratch images with the old Nix compiler keep the GNU loader and libraries
# in their immutable store. Keep library lookup local to the unpacked tools.
node_rust_nix() {
  local loader gcc_lib z_lib program libs tool
  loader=$(gcc -print-file-name="$loader_name") || return 1
  gcc_lib=$(gcc -print-file-name=libgcc_s.so.1) || return 1
  z_lib=$(ldd "$(type -P curl)" | awk '$1=="libz.so.1" {print $3}') || return 1
  [[ $loader == /nix/store/* && -x $loader && $gcc_lib == /nix/store/* &&
     -f $gcc_lib && $z_lib == /nix/store/* && -f $z_lib ]] || return 1
  libs="$prefix/lib:${loader%/*}:${gcc_lib%/*}:${z_lib%/*}"
  mkdir "$prefix/shims" || return 1
  for program in cargo rustc rustdoc; do
    printf '#!/usr/bin/env bash\nexec %q --library-path %q %q "$@"\n' "$loader" \
      "$libs" "$prefix/bin/$program" \
      > "$prefix/shims/$program" || return 1
    chmod 700 "$prefix/shims/$program" || return 1
  done
  # gcc-ld locates rust-lld beside itself, outside PATH. The loader flags
  # used to run rustc do not reach this second exec. Wrap the job's private
  # binary in place and retain argv[0] for LLVM's driver selection.
  for program in rust-lld rust-objcopy; do
    tool="$prefix/lib/rustlib/$host/bin/$program"
    [[ -x $tool && ! -L $tool && ! -e $tool.real ]] || return 1
    mv -- "$tool" "$tool.real" || return 1
    printf '#!/usr/bin/env bash\nexec %q --argv0 "$0" --library-path %q %q "$@"\n' \
      "$loader" "$libs" "$tool.real" >"$tool" || return 1
    chmod 700 "$tool" || return 1
  done
  export PATH="$prefix/shims:$PATH"
}

# Every target builds native host tools first, including cross builds.
# Verify the actual linker before checkout dependencies start compiling.
node_rust_link_check() (
  local work
  work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/node-link.XXXXXXXX") || return 1
  trap 'rm -rf -- "$work"' EXIT
  printf '%s\n' 'fn main() {}' | "$RUSTC" --crate-name node_link_check -o "$work/check" - || return 1
  "$work/check"
)

node_rust_toolchain() {
  local version=1.100.1 host loader_name target prefix
  case $(uname -m) in
    x86_64|amd64) host=x86_64-unknown-linux-gnu; loader_name=ld-linux-x86-64.so.2 ;;
    arm64|aarch64) host=aarch64-unknown-linux-gnu; loader_name=ld-linux-aarch64.so.1 ;;
    *) echo "::error::unsupported Linux builder" >&2; return 1 ;;
  esac
  target=${1:-$host}
  case $target in
    "$host"|x86_64-apple-darwin|aarch64-apple-darwin|x86_64-pc-windows-gnu) ;;
    *) echo "::error::unsupported Rust target" >&2; return 1 ;;
  esac
  if ! node_rust_ready "$version" "$host" "$target"; then
    prefix=$(mktemp -d "${RUNNER_TEMP:-/tmp}/node-rust.XXXXXXXX") || return 1
    node_rust_unpack rustc "$host" || return 1
    node_rust_unpack cargo "$host" || return 1
    node_rust_unpack rust-std "$host" || return 1
    if [[ $target != "$host" ]]; then
      node_rust_unpack rust-std "$target" || return 1
    fi
    export PATH="$prefix/bin:$PATH"
    if [[ $(gcc -print-file-name="$loader_name" 2>/dev/null) == /nix/store/* ]]; then
      node_rust_nix || return 1
    fi
    node_rust_ready "$version" "$host" "$target" || return 1
  fi
  RUSTC=$(type -P rustc) || return 1
  RUSTDOC=$(type -P rustdoc) || return 1
  export RUSTC RUSTDOC CARGO_BUILD_RUSTC="$RUSTC"
  node_rust_link_check || { echo "::error::Rust host link check failed" >&2; return 1; }
}
