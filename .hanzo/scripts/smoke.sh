#!/usr/bin/env bash
# A validator that cannot state its own identity cannot join a committee: publish
# a line, then answer for the chain it was issued. Runs the built binary.
set -euo pipefail
bin=${1:?hanzo-chain binary}
d=$(mktemp -d)
"$bin" --data "$d" --publish > "$d/committee"
test -s "$d/committee"
"$bin" --network mainnet --data "$d" --committee "$d/committee" \
  --peers 127.0.0.1:9631 --rpc 127.0.0.1:9630 --mesh 127.0.0.1:9631 &
pid=$!
trap 'kill $pid 2>/dev/null || true; rm -rf "$d"' EXIT
for _ in $(seq 1 30); do
  got=$(curl -fsS --max-time 2 -X POST http://127.0.0.1:9630/v1/chain/hanzo/rpc \
        -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' 2>/dev/null || true)
  case "$got" in *0x9063*) echo "hanzo-chain answers for chain 36963"; exit 0 ;; esac
  sleep 1
done
echo "::error::hanzo-chain never answered for its chain" >&2
exit 1
