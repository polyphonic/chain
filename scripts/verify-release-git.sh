#!/usr/bin/env bash
# Only accept the pinned key registered to the designated release operator.
set -euo pipefail
operator=${RELEASE_OPERATOR:?Missing release operator}
fingerprint=${RELEASE_GIT_FINGERPRINT:?Missing Git fingerprint}
[[ $operator =~ ^[[:alnum:]-]+$ && $fingerprint =~ ^[0-9A-F]{40}$ ]] || exit 1
[[ $1 =~ ^[0-9a-f]{40}$ && $2 =~ ^[0-9a-f]{40}$ ]] || exit 1
[[ $(git rev-parse "$1^{commit}") == "$2" ]] || exit 1
export GNUPGHOME
GNUPGHOME=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-.}}/chain-gpg.XXXXXXXX")
trap 'rm -rf "$GNUPGHOME"' EXIT
gh api "users/$operator/gpg_keys" | jq -er --arg id "${fingerprint:24}" \
  '.[] | select(.key_id == $id and .can_sign) | .raw_key' | gpg --batch --import
verify() {
  git -c gpg.program=gpg "$1" --raw "$2" 2>"$GNUPGHOME/status" || exit 1
  grep -Fq "[GNUPG:] VALIDSIG $fingerprint " "$GNUPGHOME/status" || exit 1
  if grep -Eq ' (BADSIG|EXPKEYSIG|EXPSIG|REVKEYSIG|ERRSIG) ' "$GNUPGHOME/status"; then exit 1; fi
}
verify verify-tag "$1"
verify verify-commit "$2"
printf 'Signed tag and commit verified for %s.\n' "$operator"
