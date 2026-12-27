#!/bin/sh
# Explicit, once-off CLI deployment. No GitHub integration or repository upload.
set -eu
project=''
scope=''
production=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --project) [ "$#" -ge 2 ] || exit 2; project="$2"; shift 2 ;;
    --scope) [ "$#" -ge 2 ] || exit 2; scope="$2"; shift 2 ;;
    --prod) production='--prod'; shift ;;
    --help) echo 'Usage: deploy-vercel.sh --project NAME --scope TEAM [--prod]'; exit 0 ;;
    *) echo 'Usage: deploy-vercel.sh --project NAME --scope TEAM [--prod]' >&2; exit 2 ;;
  esac
done
[ -n "$project" ] && [ -n "$scope" ] || { echo 'Specify the intended Vercel project and team.' >&2; exit 2; }
command -v vercel >/dev/null || { echo 'Install the Vercel CLI first.' >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
make -C "$repo" brand-prepare-deploy
# Outside the Git checkout: the CLI cannot infer an unrelated commit author or
# upload repository history. Only the reviewed static site enters this folder.
upload=$(mktemp -d "${TMPDIR:-/tmp}/chain-brand-vercel.XXXXXX")
trap 'rm -rf "$upload"' EXIT HUP INT TERM
cp -R "$repo/.build/chain-design-vercel/public" "$upload/public"
cp "$repo/.build/chain-design-vercel/vercel.json" "$upload/vercel.json"
vercel link --cwd "$upload" --project "$project" --scope "$scope" --yes
if [ -n "$production" ]; then
  vercel deploy --cwd "$upload" --scope "$scope" --prod --yes --archive=tgz
else
  # Explicit target prevents Vercel from promoting a new project's first upload.
  vercel deploy --cwd "$upload" --scope "$scope" --target=preview --yes --archive=tgz
fi
