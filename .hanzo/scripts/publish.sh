#!/usr/bin/env bash
# Upload dist/<arch>/* to the draft GitHub Release for this tag (the place
# hanzo.sh installs from). Idempotent on (tag, file name).
set -euo pipefail
dir=${1:?dir}
tag=${GITHUB_REF_NAME:?}; repo=${GITHUB_REPOSITORY:?}; tok=${GH_PAT:?GH_PAT is required to publish}
api=https://api.github.com/repos/$repo; up=https://uploads.github.com/repos/$repo
auth=(-H "Authorization: Bearer $tok" -H "Accept: application/vnd.github+json")
rid() { curl -fsS "${auth[@]}" "$api/releases?per_page=100" | jq -r --arg t "$tag" 'first(.[]|select(.tag_name==$t)|.id)//empty'; }
id=$(rid)
if [ -z "$id" ]; then
  curl -fsS -X POST "${auth[@]}" -d "$(jq -nc --arg t "$tag" --arg s "$GITHUB_SHA" '{tag_name:$t,target_commitish:$s,name:$t,draft:true,generate_release_notes:true}')" "$api/releases" >/dev/null || true
  id=$(rid)
fi
[ -n "$id" ] || { echo "::error::no release for $tag"; exit 1; }
for f in "$dir"/*; do
  n=$(basename "$f")
  old=$(curl -fsS "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r --arg n "$n" '.[]|select(.name==$n)|.id')
  [ -z "$old" ] || curl -fsS -X DELETE "${auth[@]}" "$api/releases/assets/$old" >/dev/null
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" -H 'Content-Type: application/octet-stream' --data-binary @"$f" "$up/releases/$id/assets?name=$n")
  [ "$code" = 201 ] || { echo "::error::upload $n failed ($code)"; exit 1; }
done
