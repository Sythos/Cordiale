#!/usr/bin/env bash
# Renders the release notes of a tag from its template.
#
# Usage: bash packaging/render-release-notes.sh <template> <output> [assets-dir]
#
# Reads VERSION, PACKAGE_VERSION, BUILD_ID and BUILD_ATTEMPT from the
# environment. Fails if the template has a fixed package version or a
# placeholder that stays in the output. With an assets directory it also
# fails if the name of an archive has a different package version.
set -euo pipefail

template="$1"
output="$2"
assets="${3:-}"

: "${VERSION:?}" "${PACKAGE_VERSION:?}" "${BUILD_ID:?}" "${BUILD_ATTEMPT:?}"

fail() {
  echo "$1" >&2
  exit 1
}

if ! grep -qiF 'package version: `${PACKAGE_VERSION}`' "$template"; then
  fail "$template must contain: Package version: \`\${PACKAGE_VERSION}\`"
fi

sed -e "s/\${PACKAGE_VERSION}/${PACKAGE_VERSION}/g" \
  -e "s/\${VERSION}/${VERSION}/g" \
  -e "s/\${BUILD_ID}/${BUILD_ID}/g" \
  -e "s/\${BUILD_ATTEMPT}/${BUILD_ATTEMPT}/g" \
  "$template" > "$output"

if grep -qF '${' "$output"; then
  fail "$template has an unknown placeholder"
fi

if [[ -n "$assets" ]]; then
  archives="$(find "$assets" -type f \( -name 'cordiale-*.tar.gz' -o -name 'cordiale-*.zip' \))"
  [[ -n "$archives" ]] || fail "No archive found in $assets"
  while IFS= read -r archive; do
    case "$archive" in
      *"-${PACKAGE_VERSION}.tar.gz" | *"-${PACKAGE_VERSION}.zip") ;;
      *) fail "$archive does not have the package version ${PACKAGE_VERSION}" ;;
    esac
  done <<< "$archives"
fi
