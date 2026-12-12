#!/usr/bin/env bash
# A validator that cannot state its own identity cannot join a committee: publish
# a line, then answer for the chain it was issued. Runs the built binary on
# ephemeral ports so a host listener on 9630/9631 can never mask a crash.
set -euo pipefail
bin=${1:?hanzo-chain binary}
d=$(mktemp -d)
pid=""
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$d"' EXIT

"$bin" --data "$d" --publish > "$d/committee"
test -s "$d/committee"

read -r rpc_port mesh_port < <(python3 -c '
import socket
s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s1.bind(("127.0.0.1", 0))
s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close()
s2.close()
')

# Fail immediately if anything is already listening on our ephemeral ports.
if python3 -c '
import socket, sys
for p in (int(sys.argv[1]), int(sys.argv[2])):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    if s.connect_ex(("127.0.0.1", p)) == 0:
        s.close()
        sys.exit(0)
    s.close()
sys.exit(1)
' "$rpc_port" "$mesh_port"; then
  echo "::error::ephemeral smoke port already bound (rpc=$rpc_port mesh=$mesh_port)" >&2
  exit 1
fi

"$bin" --network mainnet --data "$d" --committee "$d/committee" \
  --peers "127.0.0.1:${mesh_port}" --rpc "127.0.0.1:${rpc_port}" --mesh "127.0.0.1:${mesh_port}" \
  >"$d/smoke.log" 2>&1 &
pid=$!

for _ in $(seq 1 30); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "::error::hanzo-chain (pid $pid) exited before answering on 127.0.0.1:${rpc_port}" >&2
    cat "$d/smoke.log" >&2 || true
    exit 1
  fi
  got=$(curl --noproxy '*' -fsS --max-time 2 -X POST "http://127.0.0.1:${rpc_port}/v1/chain/hanzo/rpc" \
        -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' 2>/dev/null || true)
  case "$got" in
    *0x9063*)
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "::error::hanzo-chain (pid $pid) died while another listener answered 0x9063 on 127.0.0.1:${rpc_port}" >&2
        cat "$d/smoke.log" >&2 || true
        exit 1
      fi
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      pid=""
      if curl --noproxy '*' -fsS --max-time 1 -X POST "http://127.0.0.1:${rpc_port}/v1/chain/hanzo/rpc" \
           -H 'content-type: application/json' \
           -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' >/dev/null 2>&1; then
        echo "::error::127.0.0.1:${rpc_port} still answers after stopping hanzo-chain" >&2
        exit 1
      fi
      echo "hanzo-chain answers for chain 36963 on ephemeral 127.0.0.1:${rpc_port} (mesh 127.0.0.1:${mesh_port})"
      exit 0
      ;;
  esac
  sleep 1
done

echo "::error::hanzo-chain (pid $pid) never answered for its chain on 127.0.0.1:${rpc_port}" >&2
cat "$d/smoke.log" >&2 || true
exit 1
