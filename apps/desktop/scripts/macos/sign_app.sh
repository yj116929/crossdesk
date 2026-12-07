#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <app-bundle>" >&2
    echo "Set CROSSDESK_MACOS_SIGN_IDENTITY to a stable signing identity." >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_BUNDLE="$1"
SIGN_IDENTITY="${CROSSDESK_MACOS_SIGN_IDENTITY:-PerchDesk Local Developer}"
SIGN_HASH_OR_NAME="$SIGN_IDENTITY"
SIGN_KEYCHAIN="${CROSSDESK_MACOS_KEYCHAIN:-}"
SIGN_ARGS=(--force)
APP_ARGS=()

case "$SIGN_IDENTITY" in
    "Developer ID Application: "*)
        SIGN_ARGS+=(--options runtime --timestamp)
        APP_ARGS+=(--entitlements "$SCRIPT_DIR/entitlements.plist")
        ;;
    "PerchDesk Local Developer")
        SIGN_HASH_OR_NAME="$(python3 "$SCRIPT_DIR/ensure_local_signing_identity.py" --fingerprint)"
        SIGN_KEYCHAIN="$(security login-keychain)"
        SIGN_KEYCHAIN="${SIGN_KEYCHAIN#*\"}"
        SIGN_KEYCHAIN="${SIGN_KEYCHAIN%\"}"
        # A local certificate has no Apple Team ID for hardened runtime
        # library validation. The app still has a certificate-bound identity.
        ;;
    -)
        ;;
    *)
        echo "CROSSDESK_MACOS_SIGN_IDENTITY must be a Developer ID Application identity, 'PerchDesk Local Developer', or '-'." >&2
        exit 1
        ;;
esac

SIGN_ARGS+=(--sign "$SIGN_HASH_OR_NAME")
if [[ -n "$SIGN_KEYCHAIN" ]]; then
    SIGN_ARGS+=(--keychain "$SIGN_KEYCHAIN")
fi

for executable in PerchDesk crossdesk_updater; do
    if [[ ! -x "$APP_BUNDLE/Contents/MacOS/$executable" ]]; then
        echo "Missing app executable: $APP_BUNDLE/Contents/MacOS/$executable" >&2
        exit 1
    fi
done

if [[ ! -d "$APP_BUNDLE/Contents/Frameworks" ]]; then
    echo "Missing bundled frameworks: $APP_BUNDLE/Contents/Frameworks" >&2
    exit 1
fi

# Sign nested code explicitly, from the inside out. The updater also runs
# outside the bundle, and must retain its own valid Developer ID signature.
while IFS= read -r -d '' library; do
    codesign "${SIGN_ARGS[@]}" "$library"
done < <(find "$APP_BUNDLE/Contents/Frameworks" -type f -name '*.dylib' -print0)
codesign "${SIGN_ARGS[@]}" "$APP_BUNDLE/Contents/MacOS/crossdesk_updater"
codesign "${SIGN_ARGS[@]}" ${APP_ARGS[@]+"${APP_ARGS[@]}"} "$APP_BUNDLE"
codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

echo "App signed with: $SIGN_IDENTITY"
