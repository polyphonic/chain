#!/usr/bin/env bash
set -euo pipefail
[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || exit 1
version=$(node -p 'require("./package.json").version')
[[ "$version" =~ ^(0\.5\.0-beta\.[1-9][0-9]*|1\.0\.1)$ ]] || exit 1
[[ "$(node -p 'require("./package.json").publishConfig.tag')" == latest ]] || exit 1
tag=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/v$version" --jq 'select(.object.type == "tag") | .object.sha')
[[ "$tag" =~ ^[0-9a-f]{40}$ ]] || exit 1
bash scripts/verify-release-git.sh "$tag" "$GITHUB_SHA"
gh api "repos/$GITHUB_REPOSITORY/git/tags/$tag" > "$RUNNER_TEMP/tag.json"
jq -e --arg ref "v$version" --arg sha "$GITHUB_SHA" \
  '.tag == $ref and .verification.verified == true and .object.type == "commit" and .object.sha == $sha' "$RUNNER_TEMP/tag.json"
jq -er '.verification.payload | split("\n\n")[1:] | join("\n\n")' "$RUNNER_TEMP/tag.json" > "$RUNNER_TEMP/tag.txt"
gh api "repos/$GITHUB_REPOSITORY/releases/tags/v$version" > "$RUNNER_TEMP/release.json"
assets="$RUNNER_TEMP/chain-release"
mkdir "$assets"
gh release download "v$version" --dir "$assets" --pattern "chain-$version.tgz" \
  --pattern "chain-$version-source.tar.gz" --pattern "chain-$version-windows-x64.zip" --pattern SHA256SUMS --pattern SHA256SUMS.asc --pattern SHA256SUMS.ml-dsa-87
unset GH_TOKEN
case "$1" in
  macos) file="chain-$version.tgz" ;;
  winget) file="chain-$version-windows-x64.zip" ;;
  *) exit 1 ;;
esac
echo "$EXPECTED  $assets/$file" | shasum -a 256 --check
node scripts/release-signatures.mjs verify "$assets"
tar -xOzf "$assets/chain-$version-source.tar.gz" "chain-$version-source/SOURCE_COMMIT" | grep -Fx "$GITHUB_SHA"
(cd site && RELEASE_OPERATOR="$RELEASE_OPERATOR" node scripts/review.mjs check "$assets" \
  "$RUNNER_TEMP/release.json" "$RUNNER_TEMP/tag.txt") >> "$GITHUB_STEP_SUMMARY"
