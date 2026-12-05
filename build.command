#!/bin/bash
# macOS: builds a standalone "ST2110 AES67 Stream Viewer.app" into dist/
# (used both locally by double-click and by the GitHub Actions workflow).
#
# Signing, best available first:
#   1. "Developer ID Application" certificate in the keychain -> signed with
#      hardened runtime. With notarization credentials the app is also
#      notarized and stapled, and Gatekeeper opens it on any Mac without a
#      warning.
#   2. No certificate -> ad-hoc signature (runs on this Mac only without
#      a warning).
#
# Notarization credentials, first match wins:
#   - environment NOTARY_APPLE_ID + NOTARY_PASSWORD (app-specific password),
#     as set by CI
#   - keychain profile $NOTARY_PROFILE (default st2110-notary); one-time
#     local setup, asks for an app-specific password from
#     https://account.apple.com -> Sign-In and Security:
#       xcrun notarytool store-credentials st2110-notary \
#           --apple-id YOUR_APPLE_ID --team-id YOUR_TEAM_ID
#
# Other environment:
#   SIGN_ID   certificate SHA-1 (empty string forces ad-hoc)
#   PYI       PyInstaller command (default: local .venv); CI passes e.g.
#             "python -m PyInstaller" or an x86_64 Python under Rosetta
#   ARCH      label for the zip name (default from uname -m)
#   VERSION   bundle version (default: latest git tag)
#   NO_OPEN   set to skip opening the dist folder in Finder
#   REQUIRE_SIGNING=true / REQUIRE_NOTARIZATION=true
#             fail instead of falling back (CI sets these when the
#             certificate / a release build is expected)
set -e
cd "$(dirname "$0")"

APP_NAME="ST2110 AES67 Stream Viewer"
NOTARY_PROFILE="${NOTARY_PROFILE:-st2110-notary}"
IDENTITY_LINE="$(security find-identity -v -p codesigning 2>/dev/null |
    grep 'Developer ID Application' | head -1 || true)"
SIGN_ID="${SIGN_ID-$(echo "$IDENTITY_LINE" | awk '{print $2}')}"
TEAM_ID="${NOTARY_TEAM_ID:-$(echo "$IDENTITY_LINE" | sed -n 's/.*(\([A-Z0-9]*\))".*/\1/p')}"
VERSION="${VERSION:-$(git describe --tags --abbrev=0 2>/dev/null || true)}"
VERSION="${VERSION#v}"
VERSION="${VERSION:-0.0.0}"
ARCH="${ARCH:-$(uname -m | sed 's/arm64/mac-arm64/; s/x86_64/mac-x86_64/')}"
ZIP_NAME="ST2110-AES67-Stream-Viewer-$ARCH.zip"

if [ "$REQUIRE_SIGNING" = true ] && [ -z "$SIGN_ID" ]; then
    echo "ERROR: signing required, but no valid Developer ID Application identity found."
    exit 1
fi

if [ -z "$PYI" ]; then
    if [ ! -x .venv/bin/python ]; then
        python3 -m venv .venv
        ./.venv/bin/pip install --quiet sounddevice
    fi
    ./.venv/bin/pip install --quiet pyinstaller
    PYI="./.venv/bin/pyinstaller"
fi

# Build and sign in a temporary folder: inside an iCloud-synced folder the
# file provider keeps re-adding extended attributes that codesign rejects
# ("resource fork, Finder information, or similar detritus not allowed").
SRC="$PWD"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FINAL_APP="$SRC/dist/$APP_NAME.app"
APP="$WORK/dist/$APP_NAME.app"

ARGS=(--noconfirm --windowed --name "$APP_NAME" --icon "$SRC/icon.icns"
      --osx-bundle-identifier ch.simplexity.st2110viewer
      --distpath "$WORK/dist" --workpath "$WORK/build" --specpath "$WORK")
if [ -n "$SIGN_ID" ]; then
    # PyInstaller signs every embedded binary with hardened runtime
    ARGS+=(--codesign-identity "$SIGN_ID"
           --osx-entitlements-file "$SRC/entitlements-devid.plist")
fi
$PYI "${ARGS[@]}" aes67_pcap_to_wav.py

PLIST="$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VERSION" "$PLIST" 2>/dev/null ||
    /usr/libexec/PlistBuddy -c "Add :CFBundleVersion string $VERSION" "$PLIST"
xattr -cr "$APP"

echo
if [ -z "$SIGN_ID" ]; then
    codesign --force --deep -s - "$APP"
    echo "Ad-hoc signed (no Developer ID certificate found)."
else
    # the Info.plist changed, so seal the bundle again
    codesign --force --timestamp --options runtime \
        --entitlements "$SRC/entitlements-devid.plist" -s "$SIGN_ID" "$APP"
    codesign --verify --deep --strict "$APP"
    echo "Signed with Developer ID (team $TEAM_ID)."

    NOTARY_ARGS=()
    if [ -n "$NOTARY_APPLE_ID" ] && [ -n "$NOTARY_PASSWORD" ]; then
        NOTARY_ARGS=(--apple-id "$NOTARY_APPLE_ID" --team-id "$TEAM_ID"
                     --password "$NOTARY_PASSWORD")
    elif xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1; then
        NOTARY_ARGS=(--keychain-profile "$NOTARY_PROFILE")
    fi
    if [ ${#NOTARY_ARGS[@]} -gt 0 ]; then
        ditto -c -k --keepParent "$APP" "$WORK/notarize-upload.zip"
        xcrun notarytool submit "$WORK/notarize-upload.zip" "${NOTARY_ARGS[@]}" --wait |
            tee "$WORK/notary.log"
        grep -q "status: Accepted" "$WORK/notary.log" ||
            { echo "Notarization was not accepted."; exit 1; }
        xcrun stapler staple "$APP"
        spctl -a -vv "$APP"
        echo "Notarized and stapled."
    elif [ "$REQUIRE_NOTARIZATION" = true ]; then
        echo "ERROR: notarization required, but no credentials available."
        exit 1
    else
        echo "NOT notarized: no credentials (see the top of this script)."
        echo "Other Macs will still show a Gatekeeper warning."
    fi
fi

# hand the result over: the app plus a zip that is safe to distribute
mkdir -p "$SRC/dist"
rm -rf "$FINAL_APP" "$SRC/dist/$APP_NAME"
ditto "$APP" "$FINAL_APP"
ditto -c -k --keepParent "$APP" "$SRC/dist/$ZIP_NAME"
echo "Done: dist/$APP_NAME.app and dist/$ZIP_NAME (version $VERSION)"
[ -n "$NO_OPEN" ] || open "$SRC/dist"
