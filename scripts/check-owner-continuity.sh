#!/usr/bin/env bash
# Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause-Eco
# Offline Linux fixture. No VM, host unit, network listener, credential or production input.
set -euo pipefail
umask 077
[[ $(uname -s) == Linux && $EUID != 0 && $# == 0 ]]
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp"/{old,new,model} && rmdir -- "$tmp"' EXIT
rustc --edition=2021 -Dwarnings --test owner/main.rs -o "$tmp/model"
"$tmp/model" --test-threads=1
rustc --edition=2021 -Dwarnings owner/main.rs -o "$tmp/old"
rustc --edition=2021 -Dwarnings --cfg forward owner/main.rs -o "$tmp/new"
env -i "$tmp/old"
