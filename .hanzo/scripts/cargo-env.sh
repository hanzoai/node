# shellcheck shell=bash
# Sourced by every job step that runs cargo. All locked git dependencies are
# public, so cargo fetches over https with the git CLI and no inherited
# workstation rewrite or ssh agent. The config is private to the job and is
# removed with it; the runner's own ~/.gitconfig is never written.
cfg=$(mktemp "${RUNNER_TEMP:-/tmp}/hanzo-node-git.XXXXXX")
export GIT_CONFIG_GLOBAL="$cfg" GIT_CONFIG_NOSYSTEM=1
export CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_TERMINAL_PROMPT=0
git config --global --add url.https://github.com/.insteadOf ssh://git@github.com/
git config --global --add url.https://github.com/.insteadOf git@github.com:
