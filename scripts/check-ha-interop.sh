#!/usr/bin/env bash
# Hanzo Factory only. Use the reviewed inputs for this release inside an isolated VM.
# The node binary is a libtest artifact. The optional library directory is for musl.
set -euo pipefail
umask 077

if (( $# < 5 || $# > 6 )); then
    echo "usage: $0 NODE_TEST KV_SERVER ZAP_MODULE KV_GATEWAY K3S [KV_LIB]" >&2
    exit 2
fi
for input in "$@"; do
    [[ "$input" == /* && "$input" != / && -e "$input" ]] || exit 2
done
[[ -x "$1" && -x "$2" && -f "$3" && -x "$4" && -d "$5" ]] || exit 2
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
    fs+=(--ro-bind "$5/$rel" "/k3s/$rel")
done
if (( $# == 6 )); then
    [[ -d "$6" ]] || exit 2
    fs+=(--ro-bind "$6" /kv-lib)
fi

# The only writable host mount is the Go build cache. Loopback is private
# even for the integration cases whose upstream names contain "live".
nice -n 18 timeout -k 5s 240s bwrap --unshare-all --die-with-parent --new-session \
    --clearenv --tmpfs /tmp --tmpfs /fixtures --proc /proc --dev /dev "${fs[@]}" \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind "$1" /node-test \
    --ro-bind "$2" /fixtures/server \
    --ro-bind "$3" /fixtures/zap.so \
    --ro-bind "$4" /fixtures/gateway \
    --ro-bind "$mods" "$mods" --bind "$cache" "$cache" \
    --ro-bind "$root" /go --setenv PATH /go/bin:/usr/bin \
    --setenv GOROOT /go --setenv GOMODCACHE "$mods" --setenv GOCACHE "$cache" \
    --setenv HOME /tmp --setenv GOMAXPROCS 2 --setenv GOPROXY off --setenv GOWORK off \
    --setenv GOTOOLCHAIN local --setenv GOFLAGS "-mod=readonly -p=1 -buildvcs=false" \
    --chdir /k3s -- /bin/bash -esuo pipefail <<'ISOLATED'
umask 077
fail() { echo "HA fixture failed or skipped ($1)" >&2; exit 1; }
rust_pass() {
    grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$1" || fail "$2"
}
go_pass() {
    grep -Fq -- "--- PASS: $2 (" "$1" || fail "$2"
    if grep -Fq -- '--- SKIP:' "$1"; then fail "$2"; fi
}

chmod 700 /fixtures
if [[ -d /kv-lib ]]; then
    loaders=(/kv-lib/ld-musl-*.so.1)
    [[ ${#loaders[@]} -eq 1 && -x ${loaders[0]} ]] || fail musl-loader
    cat >/fixtures/kv <<'WRAPPER'
#!/bin/sh
exec /kv-lib/ld-musl-*.so.1 --library-path /kv-lib /fixtures/server "$@"
WRAPPER
    chmod 700 /fixtures/kv
else
    ln -s /fixtures/server /fixtures/kv
fi
for mode in direct gateway; do
    case "$mode" in
        direct) name=native_kv_role_and_position ;;
        gateway) name=native_kv_role_and_position_via_gateway ;;
    esac
    timeout -k 2s 25s /node-test --ignored --exact "ha::kv_zap::tests::$name" \
        >/tmp/kv-result 2>&1 || fail "KV $mode"
    rust_pass /tmp/kv-result "KV $mode"
    echo "PASS native KV role, position and fencing ($mode)"
done

timeout -k 2s 75s /node-test --ignored --exact --nocapture ha::bootstrap_zap::tests::k3s_go_interop \
    >/tmp/boot 2>&1 || fail bootstrap
rust_pass /tmp/boot bootstrap
go_pass /tmp/boot TestRustInterop
echo "PASS K3s bootstrap with synthetic mTLS"

go test -c -o /tmp/client ./pkg/datastore/quasarzap
/node-test --ignored --exact ha::quasar_zap_kv::tests::live_go_interop_quasar_zap_kv_server >/tmp/server 2>&1 &
srv=$!
trap 'if [[ -d /fixtures/quasar ]]; then touch /fixtures/quasar/stop; fi' EXIT
for i in {1..150}; do
    [[ -s /fixtures/quasar/ready ]] && break
    sleep 0.1
done
[[ -s /fixtures/quasar/ready ]] || fail readiness
/tmp/client -test.timeout=40s -test.v -test.run='^TestLiveRustQuasarZAPKVAndWatch$' \
    -quasar-fixture=/fixtures/quasar >/tmp/client-result 2>&1 || fail client
go_pass /tmp/client-result TestLiveRustQuasarZAPKVAndWatch
touch /fixtures/quasar/stop
trap - EXIT
wait "$srv" || fail server
rust_pass /tmp/server server
echo "PASS K3s Quasar KV and watch with synthetic mTLS"
ISOLATED
