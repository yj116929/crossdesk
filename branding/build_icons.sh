#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MASTER="$PROJECT_ROOT/branding/perchdesk-app-icon-master.png"

if [[ ! -s "$MASTER" ]]; then
    echo "Missing full-bleed PerchDesk icon master: $MASTER" >&2
    exit 1
fi
command -v magick >/dev/null 2>&1 || {
    echo "ImageMagick is required to generate platform icon sizes." >&2
    exit 1
}
command -v iconutil >/dev/null 2>&1 || {
    echo "Apple iconutil is required to regenerate the macOS ICNS resource." >&2
    exit 1
}

render_png() {
    local size="$1"
    local destination="$2"
    magick "$MASTER" -resize "${size}x${size}!" -strip "$destination"
}

for size in 16 24 32 48 64 96 128 256 512; do
    render_png "$size" "$PROJECT_ROOT/apps/desktop/resources/linux/crossdesk_${size}x${size}.png"
done

render_png 300 "$PROJECT_ROOT/branding/perchdesk-app-icon.png"
render_png 432 "$PROJECT_ROOT/apps/android/app/src/main/res/drawable-nodpi/mobile_brand.png"
render_png 256 "$PROJECT_ROOT/apps/harmony/AppScope/resources/base/media/app_icon.png"
render_png 432 "$PROJECT_ROOT/apps/harmony/entry/src/main/resources/base/media/mobile_brand.png"
cp "$PROJECT_ROOT/branding/perchdesk-logo-lockup.png" \
    "$PROJECT_ROOT/apps/desktop/resources/perchdesk-logo-lockup.png"

IOS_ICON="$PROJECT_ROOT/apps/ios/CrossDeskMobile/Assets.xcassets/AppIcon.appiconset/PerchDeskAppIcon-1024.png"
render_png 1024 "$IOS_ICON"
magick "$IOS_ICON" -background '#0a3f2b' -alpha remove -alpha off -strip "$IOS_ICON"

temporary_root="$(mktemp -d "${TMPDIR:-/tmp}/perchdesk-icons.XXXXXX")"
iconset_directory="$temporary_root/PerchDesk.iconset"
mkdir -p "$iconset_directory"
trap 'rm -rf "$temporary_root"' EXIT
render_png 16 "$iconset_directory/icon_16x16.png"
render_png 32 "$iconset_directory/icon_16x16@2x.png"
render_png 32 "$iconset_directory/icon_32x32.png"
render_png 64 "$iconset_directory/icon_32x32@2x.png"
render_png 128 "$iconset_directory/icon_128x128.png"
render_png 256 "$iconset_directory/icon_128x128@2x.png"
render_png 256 "$iconset_directory/icon_256x256.png"
render_png 512 "$iconset_directory/icon_256x256@2x.png"
render_png 512 "$iconset_directory/icon_512x512.png"
render_png 1024 "$iconset_directory/icon_512x512@2x.png"
iconutil --convert icns --output "$PROJECT_ROOT/apps/desktop/resources/macos/crossdesk.icns" "$iconset_directory"
magick "$MASTER" -define icon:auto-resize=256,128,64,48,32,16 \
    "$PROJECT_ROOT/apps/desktop/resources/windows/crossdesk.ico"

echo "Generated desktop, mobile, HarmonyOS, Windows, and macOS icons from the PerchDesk master."
