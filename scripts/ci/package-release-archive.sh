#!/usr/bin/env bash
set -euo pipefail

: "${RELEASE_TARGET:?set RELEASE_TARGET to the Rust target triple}"
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to the target directory}"
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
: "${version:?missing release version in Cargo.toml}"
archive="husker-v${version}-${RELEASE_TARGET}.tar.gz"

package=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/husker-package.XXXXXX")
trap 'rm -rf "$package"' EXIT
cp "$CARGO_TARGET_DIR/$RELEASE_TARGET/release/husker" "$package/husker"
if [[ "$RELEASE_TARGET" == *-apple-darwin ]]; then
  # Virtualization.framework requires this entitlement on the archived binary.
  codesign --entitlements husker.entitlements --force --sign - "$package/husker"
  entitlements=$(codesign -d --entitlements - --xml "$package/husker" 2>/dev/null)
  if [[ "$entitlements" != *com.apple.security.virtualization* ]]; then
    echo "error: packaged husker lacks the virtualization entitlement" >&2
    exit 1
  fi
  cp husker.entitlements "$package/"
fi

tar -czf "$archive" -C "$package" .
shasum -a 256 "$archive" > "$archive.sha256"
printf 'archive=%s\nchecksum=%s\n' "$archive" "$archive.sha256" >> "${GITHUB_OUTPUT:-/dev/stdout}"
