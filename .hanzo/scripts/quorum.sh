#!/usr/bin/env bash
# The steps of .hanzo/workflows/quorum-link.yml: build one revision of hanzod and
# run the tests in daemon/tests/quorum against it. Nothing is published, signed or
# deployed, and no secret is read.
#
#   quorum.sh room                  end here unless the machine has room for a build
#   quorum.sh fetch <checkout>...   Go, Rust and every locked dependency, once
#   quorum.sh build <checkout> <name>
#   quorum.sh test <name> <pattern> <limit>
#   quorum.sh units <checkout> <pattern>      Rust tests of the daemon
#   quorum.sh suite <checkout> <name>         all Rust tests of the daemon
#   quorum.sh compare <checkout> <name> <old> what fails in one and not in the other
#   quorum.sh fails <text> <step>...          a step that has to fail, saying this
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tests=$root/daemon/tests/quorum
temp=${RUNNER_TEMP:-/tmp}
work=$temp/quorum
mkdir -p "$work"

export PATH="$work/go/bin:$PATH" GOPATH="$work/gopath" GOCACHE="$work/gocache"
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0

room() {
  local need=16 memory=6 free
  for dir in "$root" "$temp"; do
    free=$(df -Pk "$dir" | awk 'NR == 2 { print int($4 / 1048576) }')
    echo "$free GB free on the disk of $dir"
    [ "$free" -ge "$need" ] || { echo "::error::Not started: $free GB are free on the disk of $dir, the build needs $need GB."; exit 1; }
  done
  free=$(awk '/^MemAvailable/ { print int($2 / 1048576) }' /proc/meminfo)
  echo "$free GB of memory available"
  [ "$free" -ge "$memory" ] || { echo "::error::Not started: $free GB of memory are available, the build needs $memory GB."; exit 1; }
}

# All downloads together stay below 25 MB/s: the Go archive by curl's own limit,
# everything after it through one proxy that keeps 20 MB/s.
fetch() {
  local version=1.27.5 arch sum
  case "$(uname -m)" in
    aarch64 | arm64) arch=arm64 sum=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
    x86_64 | amd64) arch=amd64 sum=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
    *) echo "::error::unsupported machine $(uname -m)"; exit 1 ;;
  esac
  if [ ! -x "$work/go/bin/go" ]; then
    curl -fsSL --limit-rate 20M "https://go.dev/dl/go$version.linux-$arch.tar.gz" -o "$work/go.tar.gz"
    echo "$sum  $work/go.tar.gz" | sha256sum -c -
    tar -xzf "$work/go.tar.gz" -C "$work"
    rm "$work/go.tar.gz"
  fi

  (cd "$tests" && go build -o "$work/throttle" ./throttle)
  : > "$work/proxy"
  "$work/throttle" -mb 20 > "$work/proxy" &
  # shellcheck disable=SC2064
  trap "kill $!" EXIT
  until [ -s "$work/proxy" ]; do sleep 0.1; done
  https_proxy="http://$(head -1 "$work/proxy")"
  export https_proxy HTTPS_PROXY="$https_proxy"

  (cd "$tests" && go mod download && go mod verify)
  # shellcheck source=cargo-env.sh
  . "$root/.hanzo/scripts/cargo-env.sh"
  zapdb
  for checkout in "$@"; do
    cargo fetch --locked --manifest-path "$checkout/Cargo.toml"
  done
}

# hanzod is locked to zapdb v3.1.14, which its public repository does not have: that
# ends at v3.1.13. The two commits on top are in a bundle beside this script. The lock
# file names the commit, so nothing else can be built in its place.
zapdb() {
  local url=https://github.com/lux-rs/zapdb.git repo=$work/zapdb.git
  [ -d "$repo" ] || git clone --quiet --bare "$url" "$repo"
  git -C "$repo" fetch --quiet "$root/.hanzo/scripts/zapdb-v3.1.14.bundle" 'refs/tags/*:refs/tags/*'
  git config --global "url.file://$repo.insteadOf" "$url"
}

# The release profile without link-time optimisation and at the first
# optimisation level: the same code and checks, built with four jobs in the memory
# this job may use.
profile() {
  # shellcheck source=cargo-env.sh
  . "$root/.hanzo/scripts/cargo-env.sh"
  export CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$work/target
  export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_OPT_LEVEL=1 CARGO_PROFILE_RELEASE_DEBUG=0
}

# All checkouts share one target directory, and cargo tells the same package of two of
# them apart by the age of its files alone: what was checked out before the last build
# passes for built. So a checkout whose turn it is counts as changed.
turn() {
  local checkout last=$work/target.of
  checkout=$(cd "$1" && pwd)
  [ "$(cat "$last" 2>/dev/null)" = "$checkout" ] || find "$checkout/daemon" -name '*.rs' -exec touch {} +
  echo "$checkout" > "$last"
}

build() {
  local checkout=$1 name=$2
  echo "hanzod of $(git -C "$checkout" log -1 --format='%H %s')"
  [ -z "$(git -C "$checkout" status --porcelain)" ] || { echo "::error::$checkout is not as committed"; exit 1; }
  profile
  turn "$checkout"
  nice -n 19 cargo build --release --locked --offline --manifest-path "$checkout/Cargo.toml" -p hanzod --bin hanzod
  install -m 755 "$CARGO_TARGET_DIR/release/hanzod" "$work/$name"
  "$work/$name" --version
}

units() {
  local checkout=$1 pattern=$2
  profile
  turn "$checkout"
  nice -n 19 cargo test --release --locked --offline --manifest-path "$checkout/Cargo.toml" -p hanzod --lib "$pattern"
}

# Every Rust test of the daemon, one line per failure in <name>.failed. A failure ends
# nothing here: compare says which of them are new.
suite() {
  local checkout=$1 name=$2 log=$work/$2.suite
  profile
  turn "$checkout"
  nice -n 19 cargo test --release --locked --offline --no-fail-fast --manifest-path "$checkout/Cargo.toml" -p hanzod 2>&1 | tee "$log" | grep -E '^(error|test result|     Running)' || true
  grep -q '^test result' "$log" || { tail -40 "$log"; echo "::error::$name: no test ran"; exit 1; }
  sed -nE 's/^test (.*) \.\.\. FAILED$/\1/p' "$log" | sort -u > "$work/$name.failed"
  echo "$name: $(wc -l < "$work/$name.failed") tests failed"
}

# What fails in <new> and not in <old> runs ten more times on its own in <new>.
compare() {
  local checkout=$1 new=$2 old=$3 name bad=0 i passed
  echo "== fail in both"; comm -12 "$work/$new.failed" "$work/$old.failed"
  echo "== only in $old"; comm -13 "$work/$new.failed" "$work/$old.failed"
  echo "== only in $new"; comm -23 "$work/$new.failed" "$work/$old.failed" | tee "$work/news"
  profile
  turn "$checkout"
  while read -r name; do
    grep -A25 -F -- "---- $name stdout" "$work/$new.suite" | head -30
    passed=0
    for i in 1 2 3 4 5 6 7 8 9 10; do
      nice -n 19 cargo test --release --locked --offline --manifest-path "$checkout/Cargo.toml" -p hanzod --lib --bins -- --exact "$name" < /dev/null > "$work/again" 2>&1 && passed=$((passed + 1))
    done
    echo "RESULT $name: passed $passed of 10 on its own"
    [ "$passed" = 10 ] || bad=1
  done < "$work/news"
  exit "$bad"
}

# A test that has never failed proves nothing. The step has to fail, and with
# this text: a build that breaks is not the failure that is asked for.
fails() {
  local text=$1 log
  shift
  log=$(mktemp "$work/fails.XXXXXX")
  if bash "$0" "$@" 2>&1 | tee "$log"; then
    echo "::error::passed, but it has to fail with: $text"
    exit 1
  fi
  grep -qF -- "$text" "$log" || { echo "::error::failed, but not with: $text"; exit 1; }
  echo "Failed as it has to: $text"
}

run() {
  local name=$1 pattern=$2 limit=$3 log=$work/$1.log failed=0
  cd "$tests"
  HANZOD=$work/$name go test -count=1 -v -timeout "$limit" -run "$pattern" . 2>&1 | tee "$log" || failed=1
  echo
  echo "== $name =="
  grep -E 'RESULT|stood still|^(---|FAIL|ok|panic)' "$log" || true
  exit "$failed"
}

command=${1:?room, fetch, build, test, units, suite, compare or fails}
shift
case "$command" in
  room) room ;;
  fetch) fetch "$@" ;;
  build) build "$@" ;;
  test) run "$@" ;;
  units) units "$@" ;;
  suite) suite "$@" ;;
  compare) compare "$@" ;;
  fails) fails "$@" ;;
  *) echo "unknown step $command"; exit 2 ;;
esac
