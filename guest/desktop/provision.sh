#!/bin/sh
# Executed only inside a disposable Debian builder VM by `husker desktop prepare`,
# which passes the guest helper's source in HUSKER_DESKTOP_HELPER.
set -eu
export DEBIAN_FRONTEND=noninteractive
export HOME=/root
apt-get update
apt-get install -y --no-install-recommends ca-certificates procps util-linux \
    xvfb openbox dbus-daemon firefox-esr xdotool scrot \
    x11-utils x11-xserver-utils fonts-dejavu-core fonts-liberation \
    fonts-noto-core fonts-noto-color-emoji fonts-noto-cjk

id desktop >/dev/null 2>&1 || useradd --create-home --shell /bin/bash desktop
printf '%s\n' "${HUSKER_DESKTOP_HELPER:?}" > /usr/local/bin/husker-desktop
chmod 0755 /usr/local/bin/husker-desktop

# Open application windows at full size, and leave dialogs as they are.
sed 's#</applications>#<application type="normal"><maximized>yes</maximized></application>&#' \
    /etc/xdg/openbox/rc.xml > /etc/xdg/openbox/rc.xml.new
grep -q '<application type="normal"><maximized>' /etc/xdg/openbox/rc.xml.new
mv /etc/xdg/openbox/rc.xml.new /etc/xdg/openbox/rc.xml

# Nothing may change the screen by itself: no blinking caret and no animations.
# Firefox passes the second on to pages as prefers-reduced-motion.
mkdir -p /etc/gtk-3.0
cat > /etc/gtk-3.0/settings.ini <<'INI'
[Settings]
gtk-cursor-blink=false
gtk-enable-animations=false
INI

# Nothing may cover the page: no first-run pages, prompts or updates.
mkdir -p /etc/firefox/policies /etc/husker
cat > /etc/firefox/policies/policies.json <<'JSON'
{
  "policies": {
    "DisableAppUpdate": true,
    "DisableFirefoxStudies": true,
    "DisableTelemetry": true,
    "DontCheckDefaultBrowser": true,
    "NoDefaultBookmarks": true,
    "OfferToSaveLogins": false,
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": "",
    "SkipTermsOfUse": true,
    "Homepage": { "URL": "about:blank", "StartPage": "none" },
    "UserMessaging": {
      "ExtensionRecommendations": false,
      "FeatureRecommendations": false,
      "MoreFromMozilla": false,
      "SkipOnboarding": true
    },
    "Preferences": {
      "datareporting.policy.dataSubmissionPolicyBypassNotification": { "Value": true, "Status": "locked" }
    }
  }
}
JSON

# Record resolved versions. Prepared image names are immutable.
dpkg-query -W -f='${Package}=${Version}\n' > /etc/husker/desktop-manifest.txt
apt-get clean
rm -rf /var/lib/apt/lists/*
