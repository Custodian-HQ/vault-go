#!/bin/sh
# Copies the business API spec from a checkout of the API source and pins it. The tests check that the SDK calls exactly the
# operations the spec lists. Review the diff before committing: it shows what the API changed.
# Usage: scripts/vendor-spec.sh <path to source checkout>
set -eu
src=${1:?usage: scripts/vendor-spec.sh <path to source checkout>}/docs/openapi-vault.yaml
root=$(cd "$(dirname "$0")/.." && pwd)
# The SDK keeps its own info.version (the release tag), so the API's version never replaces it.
ver=$(awk '/^info:/{i=1} i && /^  version:/{print $2; exit}' "$root/testdata/openapi-vault.yaml")
[ -n "$ver" ] || { echo "no version in the vendored spec"; exit 1; }
awk -v v="$ver" '/^info:/{i=1} i && !d && /^  version:/{print "  version: " v; d=1; next} {print}' "$src" > "$root/testdata/openapi-vault.yaml"
cp "$root/testdata/openapi-vault.yaml" "$root/spec/openapi-vault.yaml"
shasum -a 256 "$root/testdata/openapi-vault.yaml" | cut -d' ' -f1 > "$root/testdata/openapi-vault.lock"
echo "vendored the spec; pinned $(cat "$root/testdata/openapi-vault.lock")"
