#!/bin/bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
output="$src/build"
tests_only=false
case "$#:${1-}" in
    0:) ;;
    1:--test-only) tests_only=true ;;
    2:--output-dir) output=$2 ;;
    *) echo "usage: $0 [--test-only | --output-dir DIR]" >&2; exit 2 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
target=arm64-apple-macosx12.0
cp "$src/VPSMonitor.swift" "$tmp/main.swift"
swiftc -D MONITOR_TESTS -target "$target" "$tmp/main.swift" "$src/MonitorTests.swift" -o "$tmp/MonitorTests"
(cd "$tmp" && ./MonitorTests)
if "$tests_only"; then exit 0; fi

app="$tmp/VPSMonitor.app"
bin="$app/Contents/MacOS/VPSMonitor"
mkdir -p "$app/Contents/MacOS"
swiftc -O -target "$target" "$src/VPSMonitor.swift" -o "$bin"
"$bin" --print-default-config > "$tmp/default.json"
cmp "$tmp/default.json" "$src/config.example.json"
echo "PASS default config matches template"
"$bin" --validate-config "$src/config.example.json"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>VPSMonitor</string>
    <key>CFBundleIdentifier</key><string>com.example.vpsmonitor</string>
    <key>CFBundleName</key><string>VPSMonitor</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>12.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force --deep --sign - "$app"
mkdir -p "$output"
if [[ -e "$output/VPSMonitor.app" || -L "$output/VPSMonitor.app" ]]; then
    echo "VPSMonitor.app already exists. Choose a new --output-dir." >&2
    exit 1
fi
mv "$app" "$output/"
codesign --verify --verbose=2 "$output/VPSMonitor.app"
echo "PASS built $output/VPSMonitor.app"
