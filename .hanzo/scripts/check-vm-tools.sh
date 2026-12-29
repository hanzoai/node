#!/usr/bin/env bash
# Fail before release LTO if the native runner lacks the VM test providers.
# Mirror vm_node::run::system_bin. Never resolve programs from the checkout,
# PATH or a job override. Nix runnerEnv exposes the locked tools under /bin.
set -euo pipefail
check() {
  local tool=$1 package=$2 flag=$3 dir
  for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [[ -f "$dir/$tool" ]]; then
      if [[ -x "$dir/$tool" ]] && "$dir/$tool" "$flag" >/dev/null 2>&1; then
        return 0
      fi
      break
    fi
  done
  echo "::error::VM test provider $tool unavailable. Use a native runner with $package (/bin/$tool)." >&2
  return 1
}
check mke2fs e2fsprogs -V
check systemctl systemd --version
check nft nftables --version
check unshare util-linux --version
