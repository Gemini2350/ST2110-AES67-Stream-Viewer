#!/bin/bash
# CI only: import the Developer ID certificate from the repository secrets
# into a temporary keychain so build.command can sign with it.
# Expects MACOS_CERT_P12_BASE64 and MACOS_CERT_PASSWORD in the environment.
set -euo pipefail

KEYCHAIN="$RUNNER_TEMP/signing.keychain-db"
KEYCHAIN_PASSWORD="$(uuidgen)"
P12="$RUNNER_TEMP/cert.p12"

echo "$MACOS_CERT_P12_BASE64" | base64 --decode > "$P12"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security set-keychain-settings -lut 21600 "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import "$P12" -P "$MACOS_CERT_PASSWORD" -f pkcs12 \
    -T /usr/bin/codesign -k "$KEYCHAIN"
rm -f "$P12"
# let codesign use the key without a UI prompt
security set-key-partition-list -S apple-tool:,apple: \
    -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
# put the keychain on the search list (keeping the existing ones)
security list-keychains -d user -s "$KEYCHAIN" \
    $(security list-keychains -d user | tr -d '"')
security find-identity -v -p codesigning "$KEYCHAIN" | sed 's/[0-9A-F]\{40\}/<sha1>/'
