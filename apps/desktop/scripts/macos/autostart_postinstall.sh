#!/bin/bash
# Only run the installed binary on the live system volume. Use each user's
# identity to read their settings and update their own LaunchAgent.
[[ "${3:-}" == / ]] || exit 0
TARGET_VOLUME="${3%/}"
INSTALL_LOCATION="${2%/}"
if [[ "$INSTALL_LOCATION" == "/" || -z "$INSTALL_LOCATION" ]]; then
    APPLICATIONS_DIR="${TARGET_VOLUME}/Applications"
else
    APPLICATIONS_DIR="${TARGET_VOLUME}${INSTALL_LOCATION}"
fi
[[ -n "$APPLICATIONS_DIR" ]] || APPLICATIONS_DIR="/Applications"
application="${APPLICATIONS_DIR}/PerchDesk.app"
executable="${application}/Contents/MacOS/PerchDesk"
[[ -x "$executable" ]] || exit 0
lsregister="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
while read -r account uid; do
    [[ "$uid" =~ ^[0-9]+$ && "$uid" -ge 500 && "$account" != nobody ]] || continue
    if [[ -x "$lsregister" ]]; then
        /usr/bin/sudo -n -H -u "#$uid" -- "$lsregister" -f "$application" ||
            echo "PerchDesk launch registration will retry at the next login for $account." >&2
    fi
    /usr/bin/sudo -n -H -u "#$uid" -- /bin/sh -c '
        if [ -f "$HOME/.cache/CrossDesk/config.ini" ] ||
           [ -f "$HOME/Library/LaunchAgents/CrossDesk.plist" ]; then
            exec "$1" --autostart-migrate
        fi' sh "$executable" ||
        echo "PerchDesk will retry startup migration on the next launch for $account." >&2
done < <(/usr/bin/dscl . -list /Users UniqueID)
exit 0
