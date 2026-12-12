#!/usr/bin/env bash
# Detached GPG signatures over every file in <dir>, with the fleet's Linux signing
# identity (the GPG_PRIVATE_KEY / GPG_PASSPHRASE contract of hanzoai/ci-signing
# sign-linux.yml). No key is created here. A tag build refuses to ship unsigned;
# any other build says plainly that it is unsigned.
set -euo pipefail
dir=${1:?dir}
if [ -z "${GPG_PRIVATE_KEY:-}" ]; then
  if [[ "${GITHUB_REF:-}" == refs/tags/v* ]]; then
    echo "::error::GPG_PRIVATE_KEY is not available to this run; refusing to release unsigned artifacts"; exit 1
  fi
  echo "::warning::UNSIGNED: no GPG_PRIVATE_KEY for this run (not a release)"
  echo unsigned > "$dir/UNSIGNED"
  exit 0
fi
home=$(mktemp -d); chmod 700 "$home"; export GNUPGHOME=$home
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$home"' EXIT
printf '%s' "$GPG_PRIVATE_KEY" | base64 --decode | gpg --batch --import
key=$(gpg --list-secret-keys --with-colons | awk -F: '/^sec/{print $5; exit}')
test -n "$key" || { echo "::error::no secret key imported"; exit 1; }
for f in "$dir"/*; do
  case "$f" in *.asc|*/UNSIGNED) continue ;; esac
  gpg --batch --yes --pinentry-mode loopback --passphrase "${GPG_PASSPHRASE:-}" \
      --local-user "$key" --armor --detach-sign --output "$f.asc" "$f"
done
gpg --armor --export "$key" > "$dir/signing-pubkey.asc"
echo "signed with key $key"
