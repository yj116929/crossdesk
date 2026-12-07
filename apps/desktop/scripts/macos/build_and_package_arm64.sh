#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"

if [[ "$(uname -m)" != "arm64" ]]; then
    echo "Run this script on an Apple Silicon Mac." >&2
    exit 1
fi
APP_ONLY=false
VERSION_ARG=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --app-only)
            if [[ "$APP_ONLY" == true ]]; then
                echo "Usage: $0 [version] [--app-only]" >&2
                exit 2
            fi
            APP_ONLY=true
            ;;
        -*)
            echo "Usage: $0 [version] [--app-only]" >&2
            exit 2
            ;;
        *)
            if [[ -n "$VERSION_ARG" ]]; then
                echo "Usage: $0 [version] [--app-only]" >&2
                exit 2
            fi
            VERSION_ARG="$1"
            ;;
    esac
    shift
done

ANDROID_VERSION="$(sed -n 's/^crossdeskVersionName=//p' "$PROJECT_ROOT/apps/android/gradle.properties" | head -n 1)"
DESKTOP_VERSION="$(awk '
    /option\("CROSSDESK_VERSION"\)/ { in_version = 1; next }
    in_version && /set_default/ {
        sub(/.*set_default\("/, "")
        sub(/"\).*/, "")
        print
        exit
    }
' "$PROJECT_ROOT/apps/desktop/xmake/options.lua")"
VERSION="${VERSION_ARG:-$ANDROID_VERSION}"
if [[ -z "$VERSION" || "$VERSION" != "$ANDROID_VERSION" || "$VERSION" != "$DESKTOP_VERSION" ]]; then
    echo "Client versions differ. Android=$ANDROID_VERSION Desktop=$DESKTOP_VERSION Requested=${VERSION_ARG:-$ANDROID_VERSION}" >&2
    echo "Synchronize client versions with: python3 scripts/version.py set client <version>" >&2
    exit 1
fi
if ! command -v xmake >/dev/null 2>&1 || ! xcode-select -p >/dev/null 2>&1; then
    echo "Install Xcode Command Line Tools and Xmake before building." >&2
    exit 1
fi

cd "$PROJECT_ROOT"
xmake f -c -m release --target_minver=14.0 --CROSSDESK_VERSION="$VERSION" --USE_CUDA=false -y
xmake b -P "$PROJECT_ROOT" -j1 -y crossdesk

BUILD_DIR="$PROJECT_ROOT/build/macosx/arm64/release"
for file in crossdesk crossdesk_updater libslint_cpp.dylib; do
    if [[ ! -s "$BUILD_DIR/$file" ]]; then
        echo "The desktop build is missing $BUILD_DIR/$file." >&2
        exit 1
    fi
    lipo "$BUILD_DIR/$file" -verify_arch arm64 >/dev/null
done

if [[ "$APP_ONLY" == true ]]; then
    bash "$SCRIPT_DIR/pkg_arm64.sh" "$VERSION" --app-only
    APP_BUNDLE="$PROJECT_ROOT/build/artifacts/PerchDesk-macos-arm64-${VERSION}.app"
    if [[ ! -x "$APP_BUNDLE/Contents/MacOS/PerchDesk" ]]; then
        echo "The build did not produce $APP_BUNDLE." >&2
        exit 1
    fi
    codesign --verify --deep --strict "$APP_BUNDLE"
    shasum -a 256 "$APP_BUNDLE/Contents/MacOS/PerchDesk"
    APP_FINGERPRINT="$(python3 "$SCRIPT_DIR/ensure_local_signing_identity.py" --fingerprint 2>/dev/null || true)"
    if [[ -n "$APP_FINGERPRINT" && "${CROSSDESK_MACOS_SIGN_IDENTITY:-}" != "-" ]]; then
        OUTPUT_ZIP="$PROJECT_ROOT/build/artifacts/PerchDesk-macos-arm64-${VERSION}.app.zip"
        ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$OUTPUT_ZIP"
        shasum -a 256 "$OUTPUT_ZIP"
        echo "macOS app archive ready: $OUTPUT_ZIP"
    fi
    echo "macOS app bundle ready: $APP_BUNDLE"
    exit 0
fi

bash "$SCRIPT_DIR/pkg_arm64.sh" "$VERSION"

PACKAGE="$PROJECT_ROOT/crossdesk-macos-arm64-${VERSION}.pkg"
OUTPUT_DIR="$PROJECT_ROOT/build/artifacts"
OUTPUT="$OUTPUT_DIR/PerchDesk-macos-arm64-${VERSION}.pkg"
if [[ ! -s "$PACKAGE" ]]; then
    echo "The packaging script did not produce $PACKAGE." >&2
    exit 1
fi
mkdir -p "$OUTPUT_DIR"
mv -f "$PACKAGE" "$OUTPUT"
pkgutil --payload-files "$OUTPUT" >/dev/null
if ! pkgutil --payload-files "$OUTPUT" | grep -Fxq './Applications/PerchDesk.app'; then
    echo "The installer payload does not place PerchDesk.app at the Applications root." >&2
    exit 1
fi
shasum -a 256 "$OUTPUT"
echo "macOS test package ready: $OUTPUT"
