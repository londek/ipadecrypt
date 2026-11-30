#!/usr/bin/env bash
# Build Ipadecrypt.app: the pure-Go CLI plus the native webview window, bundled
# so double-clicking opens the GUI. Run on macOS.
#
#   ./packaging/macos/build-app.sh [version]
#
# Output: desktop/dist/Ipadecrypt.app
set -euo pipefail

version="${1:-dev}"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
desktop="$(cd "$here/../.." && pwd)"
repo="$(cd "$desktop/.." && pwd)"

app="$desktop/dist/Ipadecrypt.app"
macos="$app/Contents/MacOS"
resources="$app/Contents/Resources"

echo "==> cleaning $app"
rm -rf "$app"
mkdir -p "$macos" "$resources"

# The CLI stays pure Go and CGO-free, exactly as released.
echo "==> building ipadecrypt (CLI)"
( cd "$repo" && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.Version=v${version}" \
    -o "$macos/ipadecrypt" ./cmd/ipadecrypt )

# The window host needs CGO and links the system WebKit framework.
echo "==> building ipadecrypt-gui (window)"
( cd "$desktop" && CGO_ENABLED=1 go build -trimpath \
    -ldflags "-s -w" \
    -o "$macos/ipadecrypt-gui" . )

echo "==> writing Info.plist"
sed "s/__VERSION__/${version}/g" "$here/Info.plist" > "$app/Contents/Info.plist"

if [ -f "$here/icon.icns" ]; then
  echo "==> adding icon"
  cp "$here/icon.icns" "$resources/icon.icns"
fi

# Ad-hoc signature so Gatekeeper runs it locally without a developer ID.
echo "==> ad-hoc signing"
codesign --force --deep --sign - "$app" >/dev/null 2>&1 || \
  echo "    (codesign unavailable; the app still runs, right-click → Open the first time)"

echo "==> done: $app"
