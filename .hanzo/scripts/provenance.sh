#!/usr/bin/env bash
# SLSA v1 provenance (in-toto statement) for every tarball in <dir>. It names the
# source revision, the lockfile, the toolchain and the runner that produced the
# bytes. The statement is as trustworthy as the signature sign.sh puts on it.
set -euo pipefail
target=${1:?target}; dir=${2:?dir}
command=${3:-"cargo build --release --locked -p hanzod -p hanzo-chain"}
repo=${GITHUB_REPOSITORY:?}; sha=${GITHUB_SHA:?}
server=${GITHUB_SERVER_URL:-https://git.hanzo.ai}
subjects=$(cd "$dir" && for f in *.tar.gz; do
  jq -nc --arg n "$f" --arg d "$(sha256sum "$f" | cut -d' ' -f1)" '{name:$n,digest:{sha256:$d}}'
done | jq -sc .)
jq -n \
  --argjson subject "$subjects" \
  --arg repo "$server/$repo" --arg ref "${GITHUB_REF:-}" --arg sha "$sha" \
  --arg wf "$server/$repo/.hanzo/workflows/cicd.yml@${GITHUB_REF:-}" \
  --arg lock "$(sha256sum Cargo.lock | cut -d' ' -f1)" \
  --arg rustc "$(rustc -Vv | tr '\n' ';')" --arg cargo "$(cargo -V)" \
  --arg target "$target" --arg command "$command" --arg runner "${RUNNER_NAME:-unknown}" \
  --arg run "${GITHUB_RUN_ID:-}" --arg attempt "${GITHUB_RUN_ATTEMPT:-}" \
  --arg epoch "${SOURCE_DATE_EPOCH:-}" \
  '{_type:"https://in-toto.io/Statement/v1",
    subject:$subject,
    predicateType:"https://slsa.dev/provenance/v1",
    predicate:{
      buildDefinition:{
        buildType:"https://hanzo.ai/build/cargo-native/v1",
        externalParameters:{repository:$repo,ref:$ref,workflow:$wf,target:$target,
          command:$command},
        internalParameters:{rustc:$rustc,cargo:$cargo,source_date_epoch:$epoch},
        resolvedDependencies:[
          {uri:("git+"+$repo),digest:{gitCommit:$sha}},
          {uri:"Cargo.lock",digest:{sha256:$lock}}]},
      runDetails:{
        builder:{id:("urn:hanzo:runner:"+$runner)},
        metadata:{invocationId:($run+"/"+$attempt)}}}}' \
  > "$dir/provenance-$target.intoto.json"
