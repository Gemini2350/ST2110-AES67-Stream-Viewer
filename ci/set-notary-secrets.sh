#!/bin/bash
# Check Apple notarization credentials against Apple and, only if Apple
# accepts them, store them as the repository secrets NOTARY_APPLE_ID and
# NOTARY_PASSWORD used by the release workflow. Run it yourself in a
# terminal: the values are typed here and never shown.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
TEAM_ID="${TEAM_ID:-$(security find-identity -v -p codesigning |
    sed -n 's/.*Developer ID Application.*(\([A-Z0-9]*\))".*/\1/p' | head -1)}"
[ -n "$TEAM_ID" ] || { echo "No Developer ID certificate found; set TEAM_ID=..."; exit 1; }

read -r -p "Apple ID (e-mail): " APPLE_ID
read -r -s -p "App-specific password (input hidden): " NOTARY_PW
echo
if ! [[ "$NOTARY_PW" =~ ^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}$ ]]; then
    echo "Note: that does not look like an app-specific password (four groups"
    echo "of four lowercase letters, e.g. abcd-efgh-ijkl-mnop). The normal"
    echo "Apple Account password is rejected by the notary service."
fi

echo "Checking with Apple (team $TEAM_ID) ..."
ERR="$(mktemp)"
trap 'rm -f "$ERR"' EXIT
if xcrun notarytool history --apple-id "$APPLE_ID" --team-id "$TEAM_ID" \
        --password "$NOTARY_PW" >/dev/null 2>"$ERR"; then
    echo "Apple accepted the credentials. Storing them in $REPO ..."
    printf %s "$APPLE_ID" | gh secret set NOTARY_APPLE_ID --repo "$REPO"
    printf %s "$NOTARY_PW" | gh secret set NOTARY_PASSWORD --repo "$REPO"
    # same credentials for local builds (build.command reads this profile)
    xcrun notarytool store-credentials "${NOTARY_PROFILE:-st2110-notary}" \
        --apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$NOTARY_PW" >/dev/null
    echo "Stored as local keychain profile ${NOTARY_PROFILE:-st2110-notary} too."
    echo "Done."
else
    echo "Apple REJECTED these credentials - nothing was stored:"
    sed 's/^/  /' "$ERR"
    exit 1
fi
