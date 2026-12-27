#!/bin/bash
# Run once in a local terminal. Only the two public keys belong in this checkout.
set -euo pipefail
umask 077

die() { echo "$*" >&2; exit 1; }
[[ $# == 1 && -t 0 && -t 1 ]] || die "Run in Terminal: bash scripts/setup-release-keys.sh NEW_ENCRYPTED_BACKUP_DIR"
root=$(cd "$(dirname "$0")/.." && pwd -P)
public="$root/packaging/signing"
[[ ! -e "$public" && ! -L "$public" ]] || die "Refusing to replace existing release keys."
backup=$1
[[ "$backup" == /* && ! -e "$backup" && ! -L "$backup" ]] || die "Choose a new absolute directory in the unlocked vault."
parent=$(cd "$(dirname "$backup")" && pwd -P)
case "$parent/" in
  "$root/"*|*/"Mobile Documents/"*|*/CloudStorage/*) die "Keep private keys outside source and ordinary synced folders." ;;
esac
if git -C "$parent" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  die "Choose a directory outside Git."
fi
if gpg --no-options --batch --list-keys 'Polyphonic Chain Releases' >/dev/null 2>&1; then
  die "The release identity already exists. Recover the backups instead."
fi
identity='Polyphonic Chain Releases'
if [[ -n "${CHAIN_RELEASE_EMAIL:-}" ]]; then
  [[ "$CHAIN_RELEASE_EMAIL" =~ ^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+$ ]] || die "Invalid public email address."
  identity="$identity <$CHAIN_RELEASE_EMAIL>"
fi
openssl list -signature-algorithms -select ML-DSA-87 | grep -q ML-DSA-87 || die "Use OpenSSL 3.5+."
node -e 'require("node:crypto").generateKeyPairSync("ml-dsa-87")' || die "Use Node 24.8+."
export GPG_TTY
GPG_TTY=$(tty)

# GnuPG's locks and agent sockets require a local filesystem. Only portable
# exports go to the mounted vault. Keep the path short for Darwin sockets.
primary=$(mktemp -d "${TMPDIR%/}/chain.XXXXXXXX")
cleanup() {
  gpgconf --homedir "$primary" --kill all || true
  rm -rf -- "$primary"
}
trap cleanup EXIT
private="$backup/chain-ml-dsa-87.key"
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
offline --armor --output "$primary/chain-release-secret.asc" --export-secret-keys "$id"
protected=$(offline --list-packets "$primary/chain-release-secret.asc" | grep -Fc '[v4 protected]')
[[ "$protected" == 2 ]] || die "Both OpenPGP secrets must be passphrase protected."
mkdir -m 700 "$backup"
cp "$primary/chain-release-secret.asc" "$primary/openpgp-revocs.d/$id.rev" "$backup/"
offline --armor --output "$backup/chain-release.asc" --export "$id"

echo "Use a different strong passphrase for ML-DSA-87. OpenSSL asks twice, then reads the key back."
openssl genpkey -algorithm ML-DSA-87 |
  openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 8 -out "$private"
openssl pkey -in "$private" -pubout -out "$backup/chain-ml-dsa-87.pub"
for key in "$private" "$backup/chain-release-secret.asc"; do
  [[ -s "$key" && $(wc -c < "$key") -le 8192 ]] || die "Check the backup before importing files into Chain."
done

# Import the signing subkey with a stub for the certification key.
offline --export-secret-subkeys "$id" | gpg --no-options --batch --import
gpg --no-options --batch --with-colons --list-secret-keys "$id" |
  awk -F: '$1=="sec" && $15=="#" {absent=1} $1=="ssb" && $15=="+" {signer=1}
           END {exit !(absent && signer)}' || die "Check the signing subkey in your GnuPG keyring."
mkdir "$public"
cp "$backup/chain-release.asc" "$backup/chain-ml-dsa-87.pub" "$public/"
node "$root/scripts/release-signatures.mjs" keys
echo "Compare the fingerprints in GPG Keychain. Follow docs/release-keys.md to store and verify the encrypted files in Chain."
