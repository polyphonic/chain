#!/bin/bash
# Run once in a local terminal. Only the two public keys belong in this checkout.
set -euo pipefail
umask 077

die() { echo "$*" >&2; exit 1; }
[[ $# == 2 && -t 0 && -t 1 ]] || die "Run in Terminal: bash scripts/setup-release-keys.sh NEW_PRIMARY_DIR NEW_ML_DSA_DIR"
root=$(cd "$(dirname "$0")/.." && pwd -P)
public="$root/signing"
[[ ! -e "$public" && ! -L "$public" ]] || die "Refusing to replace existing release keys."
for dir in "$@"; do
  [[ "$dir" == /* && ! -e "$dir" && ! -L "$dir" ]] || die "Choose two new absolute directories."
  parent=$(cd "$(dirname "$dir")" && pwd -P)
  case "$parent/" in
    "$root/"*|*/"Mobile Documents/"*|*/CloudStorage/*) die "Keep private keys outside source and synced folders." ;;
  esac
  if git -C "$parent" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    die "Choose a directory outside Git."
  fi
done
[[ "$1" != "$2" ]] || die "Use separate primary and signing directories."
identity='Polyphonic Chain Releases'
if [[ -n "${CHAIN_RELEASE_EMAIL:-}" ]]; then
  [[ "$CHAIN_RELEASE_EMAIL" =~ ^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+$ ]] || die "Invalid public email address."
  identity="$identity <$CHAIN_RELEASE_EMAIL>"
fi
openssl list -signature-algorithms -select ML-DSA-87 | grep -q ML-DSA-87 || die "Use OpenSSL 3.5+."
node -e 'require("node:crypto").generateKeyPairSync("ml-dsa-87")' || die "Use Node 24.8+."
export GPG_TTY
GPG_TTY=$(tty)

primary=$1
private="$2/chain-ml-dsa-87.key"
mkdir -m 700 "$primary" "$2"
trap 'gpgconf --homedir "$primary" --kill all' EXIT
cat > "$primary/gpg-agent.conf" <<'EOF'
enforce-passphrase-constraints
min-passphrase-len 20
no-allow-external-cache
EOF
offline() { gpg --no-options --homedir "$primary" --batch --pinentry-mode ask "$@"; }
echo "Choose a unique OpenPGP passphrase (at least 20 characters) in pinentry for $identity."
offline --quick-generate-key "$identity" ed25519 cert 3y
id=$(offline --with-colons --list-keys | awk -F: '$1=="fpr" {print $10}')
[[ "$id" =~ ^[0-9A-F]{40}$ && -s "$primary/openpgp-revocs.d/$id.rev" ]] || die "Check the primary key and revocation certificate."
offline --quick-add-key "$id" ed25519 sign 1y
offline --armor --output "$primary/chain-release.asc" --export "$id"

echo "Use a different strong passphrase for ML-DSA-87. OpenSSL asks twice, then reads the key back."
openssl genpkey -algorithm ML-DSA-87 |
  openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 8 -out "$private"
openssl pkey -in "$private" -pubout -out "$2/chain-ml-dsa-87.pub"

# The primary secret stays on the backup volume. No exported secret file on disk.
offline --export-secret-subkeys "$id" | gpg --no-options --batch --import
gpg --no-options --batch --with-colons --list-secret-keys "$id" |
  awk -F: '$1=="sec" && $15=="#" {absent=1} $1=="ssb" && $15=="+" {signer=1}
           END {exit !(absent && signer)}' || die "Check the signing subkey in your GnuPG keyring."
mkdir "$public"
cp "$primary/chain-release.asc" "$2/chain-ml-dsa-87.pub" "$public/"
node "$root/scripts/release-signatures.mjs" keys
echo "Compare the fingerprints in GPG Keychain. Back up and eject the volumes. No keys were uploaded."
