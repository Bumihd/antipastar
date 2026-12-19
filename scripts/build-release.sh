#!/usr/bin/env bash
# Builds the release package antipastar-<ref>.zip from a git ref: the source of the
# ref plus the dashboard build in backend/static, so servers need no Node.js.
# build-info.json names the dashboard version; install.sh uses the build only if
# it matches dashboard/package.json.
#
# Usage: scripts/build-release.sh <ref> [output-dir]     (needs git, node, npm, zip)
set -euo pipefail

ref="${1:?usage: scripts/build-release.sh <ref> [output-dir]}"
out="$(cd "${2:-.}" && pwd)"
repo="$(git rev-parse --show-toplevel)"
commit="$(git -C "$repo" rev-parse --verify "${ref}^{commit}")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Never from the working tree: only what is committed in <ref>
git -C "$repo" archive --prefix=antipastar/ "$commit" | tar -x -C "$work"
( cd "$work/antipastar/dashboard" && npm ci --no-audit --no-fund && npm run build )
rm -rf "$work/antipastar/dashboard/node_modules"

version="$(node -p "require(process.argv[1]).version" "$work/antipastar/dashboard/package.json")"
printf '{"version": "%s", "commit": "%s"}\n' "$version" "$commit" \
    > "$work/antipastar/backend/static/build-info.json"

name="antipastar-${ref//\//-}"
rm -f "$out/$name.zip" "$out/$name.zip.sha256"
( cd "$work" && zip -qr -X "$out/$name.zip" antipastar )
( cd "$out" && sha256sum "$name.zip" > "$name.zip.sha256" )
echo "$out/$name.zip"
