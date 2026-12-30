#!/usr/bin/env bash
# Offline companion to the three fixture-dependent hanzod HA tests.
# Only pass trusted local test builds. No deployed config, profiles or PKI.
set -euo pipefail
umask 077

: "${HANZO_TEST_NODE_BIN:?path to the hanzod libtest executable}"
: "${HANZO_TEST_KV_SERVER:?path to the KV server executable}"
: "${HANZO_TEST_KV_MODULE:?path to the native ZAP module}"
: "${HANZO_TEST_KV_GATEWAY:?path to the KV HA gateway executable}"
: "${K3S_SOURCE:?path to the K3s checkout}"
export GOPROXY=off GOWORK=off GOMAXPROCS=2
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.27.5}
root=$(go env GOROOT)
mods=$(go env GOMODCACHE)
cache=$(go env GOCACHE)
[[ -d "$root" && -d "$mods" && -d "$cache" && "$cache" != / ]]
fs=()
for d in /usr/bin /usr/lib /usr/lib64 /usr/libexec /usr/include; do
    if [[ -d "$d" ]]; then fs+=(--ro-bind "$d" "$d"); fi
done
for rel in go.mod go.sum pkg/cluster/bootstrapzap pkg/datastore/quasarzap; do
    fs+=(--ro-bind "$K3S_SOURCE/$rel" "/k3s/$rel")
done
if [[ -n ${HANZO_TEST_KV_LIB:-} ]]; then
    fs+=(--ro-bind "$HANZO_TEST_KV_LIB" /kv-lib)
fi

# The only writable host mount is the Go build cache. Loopback is private
# even for the integration cases whose upstream names contain "live".
nice -n 18 timeout -k 5s 240s bwrap --unshare-all --die-with-parent --new-session \
    --clearenv --tmpfs /tmp --proc /proc --dev /dev "${fs[@]}" \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind "$HANZO_TEST_NODE_BIN" /node-test \
    --ro-bind "$HANZO_TEST_KV_SERVER" /kv-server \
    --ro-bind "$HANZO_TEST_KV_MODULE" /zap.so \
    --ro-bind "$HANZO_TEST_KV_GATEWAY" /gateway \
    --ro-bind "$mods" "$mods" --bind "$cache" "$cache" \
    --ro-bind "$root" /go --setenv PATH /go/bin:/usr/bin \
    --setenv GOROOT /go --setenv GOMODCACHE "$mods" --setenv GOCACHE "$cache" \
    --setenv HOME /tmp --setenv GOMAXPROCS 2 --setenv GOPROXY off --setenv GOWORK off \
    --setenv GOTOOLCHAIN local --setenv GOFLAGS "-mod=readonly -p=1 -buildvcs=false" \
    --setenv K3S_SOURCE /k3s --chdir /k3s -- /bin/bash -esuo pipefail <<'ISOLATED'
umask 077
fail() { echo "HA fixture failed or skipped ($1)" >&2; exit 1; }
rust_pass() {
    grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$1" || fail "$2"
}
go_pass() {
    grep -Fq -- "--- PASS: $2 (" "$1" || fail "$2"
    if grep -Fq -- '--- SKIP:' "$1"; then fail "$2"; fi
}

export HANZO_TEST_KV_SERVER=/kv-server HANZO_TEST_KV_MODULE=/zap.so
if [[ -d /kv-lib ]]; then
    loaders=(/kv-lib/ld-musl-*.so.1)
    [[ ${#loaders[@]} -eq 1 && -x ${loaders[0]} ]] || fail musl-loader
    cat >/tmp/kv <<'WRAPPER'
#!/bin/sh
exec /kv-lib/ld-musl-*.so.1 --library-path /kv-lib /kv-server "$@"
WRAPPER
    chmod 700 /tmp/kv
    export HANZO_TEST_KV_SERVER=/tmp/kv
fi
for mode in direct gateway; do
    if [[ $mode == gateway ]]; then export HANZO_TEST_KV_GATEWAY=/gateway; fi
    timeout -k 2s 25s /node-test --ignored --exact ha::kv_zap::tests::native_kv_role_and_position \
        >/tmp/kv-result 2>&1 || fail "KV $mode"
    rust_pass /tmp/kv-result "KV $mode"
    echo "PASS native KV role, position and fencing ($mode)"
done
unset HANZO_TEST_KV_GATEWAY HANZO_TEST_KV_SERVER HANZO_TEST_KV_MODULE

timeout -k 2s 75s /node-test --ignored --exact --nocapture ha::bootstrap_zap::tests::k3s_go_interop \
    >/tmp/boot 2>&1 || fail bootstrap
rust_pass /tmp/boot bootstrap
go_pass /tmp/boot TestRustInterop
echo "PASS K3s bootstrap with synthetic mTLS"

go test -c -o /tmp/client ./pkg/datastore/quasarzap
export QUASAR_ZAP_INTEROP_CERT_DIR=/tmp/pki QUASAR_ZAP_INTEROP_READY_FILE=/tmp/ready QUASAR_ZAP_INTEROP_STOP_FILE=/tmp/stop
/node-test --ignored --exact ha::quasar_zap_kv::tests::live_go_interop_quasar_zap_kv_server >/tmp/server 2>&1 &
srv=$!
trap 'touch /tmp/stop' EXIT
for i in {1..150}; do
    [[ -s /tmp/ready ]] && break
    sleep 0.1
done
[[ -s /tmp/ready ]] || fail readiness
addr=$(cat /tmp/ready)
[[ "$addr" =~ ^127\.0\.0\.1:[0-9]+$ ]] || fail endpoint
QUASAR_ZAP_LIVE_ADDR="$addr" QUASAR_ZAP_LIVE_CERT_DIR=/tmp/pki \
    /tmp/client -test.timeout=40s -test.v -test.run='^TestLiveRustQuasarZAPKVAndWatch$' \
    >/tmp/client-result 2>&1 || fail client
go_pass /tmp/client-result TestLiveRustQuasarZAPKVAndWatch
touch /tmp/stop
wait "$srv" || fail server
rust_pass /tmp/server server
echo "PASS K3s Quasar KV and watch with synthetic mTLS"
ISOLATED
