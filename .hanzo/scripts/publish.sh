#!/usr/bin/env bash
# Upload dist/<arch>/* to the draft GitHub Release for this tag (the place
# hanzo.sh installs from), pre-create the single draft release (--ensure-draft),
# or verify required assets and publish the draft (--publish).
# Idempotent on (tag, file name) and safe under parallel job uploads.
set -euo pipefail

mode=${1:?usage: publish.sh --ensure-draft | --publish | <dir>}
tag=${GITHUB_REF_NAME:?}; repo=${GITHUB_REPOSITORY:?}; tok=${GH_PAT:?GH_PAT is required to publish}
api=https://api.github.com/repos/$repo; up=https://uploads.github.com/repos/$repo
auth=(-H "Authorization: Bearer $tok" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")

curlj() {
  curl -fsS --retry 5 --retry-delay 3 --retry-all-errors --connect-timeout 20 --max-time 600 "$@"
}

rid() {
  local page=1 out id=""
  while :; do
    out=$(curlj "${auth[@]}" "$api/releases?per_page=100&page=$page")
    id=$(jq -r --arg t "$tag" 'first(.[]|select(.tag_name==$t)|.id)//empty' <<<"$out")
    [ -z "$id" ] || { printf '%s' "$id"; return 0; }
    [ "$(jq length <<<"$out")" -eq 100 ] || break
    page=$((page + 1))
  done
}

ensure_draft() {
  local id
  id=$(rid)
  if [ -z "$id" ]; then
    curlj -X POST "${auth[@]}" -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg t "$tag" --arg s "$GITHUB_SHA" '{tag_name:$t,target_commitish:$s,name:$t,draft:true,generate_release_notes:true}')" \
      "$api/releases" >/dev/null || true
    id=$(rid)
  fi
  [ -n "$id" ] || { echo "::error::no release for $tag"; exit 1; }
  printf '%s' "$id"
}

if [ "$mode" = "--ensure-draft" ]; then
  id=$(ensure_draft)
  echo "draft release ready for $tag (id=$id)"
  exit 0
fi

if [ "$mode" = "--publish" ]; then
  id=$(rid)
  [ -n "$id" ] || { echo "::error::no release for $tag"; exit 1; }
  assets=$(curlj "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r '.[].name')
  missing=0
  for req in \
    hanzod-linux-amd64.tar.gz hanzod-linux-amd64.tar.gz.sha256 \
    hanzod-linux-arm64.tar.gz hanzod-linux-arm64.tar.gz.sha256 \
    hanzod-darwin-arm64.tar.gz hanzod-darwin-arm64.tar.gz.sha256 \
    hanzod-darwin-amd64.tar.gz hanzod-darwin-amd64.tar.gz.sha256
  do
    if ! grep -qxF "$req" <<<"$assets"; then
      echo "::error::missing required release asset on draft $tag: $req"
      missing=1
    fi
  done
  [ "$missing" -eq 0 ] || exit 1
  if ! grep -qxF "hanzod-windows-amd64.tar.gz" <<<"$assets"; then
    echo "::warning::hanzod-windows-amd64.tar.gz not attached to $tag (build-windows is continue-on-error)"
  fi
  curlj -X PATCH "${auth[@]}" -H 'Content-Type: application/json' -d '{"draft":false}' "$api/releases/$id" \
    | jq -r '"published \(.tag_name)"'
  exit 0
fi

dir=$mode
id=$(ensure_draft)
for f in "$dir"/*; do
  [ -f "$f" ] || continue
  n=$(basename "$f")
  size=$(wc -c < "$f" | tr -d ' ')
  # signing-pubkey.asc is identical across all parallel build legs; skip if another leg already uploaded it.
  if [ "$n" = "signing-pubkey.asc" ]; then
    have=$(curlj "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r --arg n "$n" 'first(.[]|select(.name==$n)|.size)//empty')
    if [ "$have" = "$size" ]; then
      echo "skipping $n (already uploaded, $size bytes)"
      continue
    fi
  fi
  uploaded=0
  for try in 1 2 3 4 5; do
    for old in $(curlj "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r --arg n "$n" '.[]|select(.name==$n)|.id'); do
      curl -sS --max-time 30 -o /dev/null -X DELETE "${auth[@]}" "$api/releases/assets/$old" || true
    done
    enc=$(jq -rn --arg n "$n" '$n|@uri')
    code=$(curl -sS --max-time 1800 -o /dev/null -w '%{http_code}' -X POST "${auth[@]}" \
      -H 'Content-Type: application/octet-stream' --data-binary @"$f" \
      "$up/releases/$id/assets?name=$enc" || printf '000')
    if [ "$code" = "201" ]; then
      got=$(curlj "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r --arg n "$n" 'first(.[]|select(.name==$n)|.size)//empty')
      if [ "$got" = "$size" ]; then
        echo "uploaded $n ($size bytes)"
        uploaded=1
        break
      fi
    elif [ "$n" = "signing-pubkey.asc" ] && [ "$code" = "422" ]; then
      have=$(curlj "${auth[@]}" "$api/releases/$id/assets?per_page=100" | jq -r --arg n "$n" 'first(.[]|select(.name==$n)|.size)//empty')
      if [ "$have" = "$size" ]; then
        echo "skipping $n (uploaded concurrently, $size bytes)"
        uploaded=1
        break
      fi
    fi
    echo "upload of $n failed (HTTP $code, try $try/5)" >&2
    sleep $((try * 5))
  done
  [ "$uploaded" -eq 1 ] || { echo "::error::upload $n failed after 5 attempts"; exit 1; }
done
