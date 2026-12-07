#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "${ANDROID_HOME:-}" && -z "${ANDROID_SDK_ROOT:-}" ]]; then
    if [[ -d "$HOME/Library/Android/sdk" ]]; then
        export ANDROID_HOME="$HOME/Library/Android/sdk"
        export ANDROID_SDK_ROOT="$ANDROID_HOME"
    else
        echo "Set ANDROID_HOME or ANDROID_SDK_ROOT to an installed Android SDK." >&2
        exit 1
    fi
elif [[ -z "${ANDROID_HOME:-}" ]]; then
    export ANDROID_HOME="$ANDROID_SDK_ROOT"
elif [[ -z "${ANDROID_SDK_ROOT:-}" ]]; then
    export ANDROID_SDK_ROOT="$ANDROID_HOME"
fi

VERSION="$(sed -n 's/^crossdeskVersionName=//p' "$ANDROID_ROOT/gradle.properties" | head -n 1)"
if [[ -z "$VERSION" ]]; then
    echo "Could not read the Android version from gradle.properties." >&2
    exit 1
fi

cd "$ANDROID_ROOT"
./gradlew :app:assembleDebug --no-daemon --max-workers=1

APK="$ANDROID_ROOT/app/build/outputs/apk/debug/app-debug.apk"
SIGNER="$ANDROID_SDK_ROOT/build-tools/36.0.0/apksigner"
if [[ ! -s "$APK" ]]; then
    echo "Gradle completed without producing $APK." >&2
    exit 1
fi
if [[ ! -x "$SIGNER" ]]; then
    echo "Android Build Tools 36.0.0 are required at $ANDROID_SDK_ROOT/build-tools/36.0.0." >&2
    exit 1
fi

unzip -Z1 "$APK" | rg -qx 'lib/arm64-v8a/libcrossdesk_android\.so'
"$SIGNER" verify --verbose "$APK" >/dev/null

OUTPUT_DIR="$ANDROID_ROOT/build/artifacts"
OUTPUT="$OUTPUT_DIR/PerchDesk-android-arm64-${VERSION}-debug.apk"
mkdir -p "$OUTPUT_DIR"
cp "$APK" "$OUTPUT"
shasum -a 256 "$OUTPUT"
echo "Android test package ready: $OUTPUT"
