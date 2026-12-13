# shellcheck shell=bash
# A runner may carry Rust outside the PATH a job inherits. Look in the two places
# toolchains live, and if there is none say which runner lacks it: the toolchain
# belongs to the runner's owner, never installed from a job.
if ! command -v cargo >/dev/null 2>&1; then
  for d in "$HOME/.cargo/bin" /usr/local/cargo/bin; do
    [ -x "$d/cargo" ] && PATH="$d:$PATH"
  done
  export PATH
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not installed on runner $(hostname)" >&2
  return 1 2>/dev/null || exit 1
fi
# Sourced by every job step that runs cargo. All locked git dependencies are
# public, so cargo fetches over https with the git CLI and no inherited
# workstation rewrite or ssh agent. The config is private to the job and is
# removed with it; the runner's own ~/.gitconfig is never written.
cfg=$(mktemp "${RUNNER_TEMP:-/tmp}/hanzo-node-git.XXXXXX")
export GIT_CONFIG_GLOBAL="$cfg" GIT_CONFIG_NOSYSTEM=1
export CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_TERMINAL_PROMPT=0
# No host compile cache in release builds. The runner exports RUSTC_WRAPPER and
# ~/.cargo/config.toml names rustc-wrapper; a workflow-level empty value does
# not survive the runner's env merge, so it is cleared here, in the shell that
# runs cargo. An empty CARGO_BUILD_RUSTC_WRAPPER overrides the config file.
export RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER=""
git config --global --add url.https://github.com/.insteadOf ssh://git@github.com/
git config --global --add url.https://github.com/.insteadOf git@github.com:
