#!/bin/bash
# 用法：/bin/bash build_fyl_app.sh "/绝对路径/服务器代理.app"
set -euo pipefail

app="${1-}"
if [[ "$app" != /*.app || -e "$app" || -L "$app" ]]; then
    printf '%s\n' '请指定一个尚不存在的 .app 绝对路径。' >&2
    exit 2
fi
source_dir="$(cd "$(dirname "$0")" && pwd)"
scratch=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf "$scratch"' EXIT
bundle="$scratch/Proxy.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"

for arch in arm64 x86_64; do
    /usr/bin/xcrun --sdk macosx swiftc -parse-as-library -O \
        -target "$arch-apple-macosx13.0" -module-cache-path "$scratch/modules" \
        "$source_dir/proxy_panel_fyl.swift" -o "$scratch/ServerProxy-$arch"
    /usr/bin/xcrun --sdk macosx swiftc -parse-as-library -O \
        -target "$arch-apple-macosx13.0" -module-cache-path "$scratch/modules" \
        "$source_dir/proxy_askpass_fyl.swift" -o "$scratch/ServerProxyAskpass-$arch"
    /usr/bin/xcrun --sdk macosx swiftc -O \
        -target "$arch-apple-macosx13.0" -module-cache-path "$scratch/modules" \
        "$source_dir/proxy_watch_fyl.swift" -o "$scratch/ServerProxyWatch-$arch"
done
/usr/bin/lipo -create "$scratch/ServerProxyWatch-arm64" "$scratch/ServerProxyWatch-x86_64" \
    -output "$bundle/Contents/MacOS/ServerProxyWatch"
/usr/bin/lipo -create "$scratch/ServerProxy-arm64" "$scratch/ServerProxy-x86_64" \
    -output "$bundle/Contents/MacOS/ServerProxy"
/usr/bin/lipo -create "$scratch/ServerProxyAskpass-arm64" "$scratch/ServerProxyAskpass-x86_64" \
    -output "$bundle/Contents/MacOS/ServerProxyAskpass"
/usr/bin/install -m 700 "$source_dir/proxy_tunnel_fyl.sh" "$bundle/Contents/Resources/proxy_tunnel_fyl.sh"

/usr/bin/install -m 600 "$source_dir/proxy_gpu_tasks_fyl.py" "$bundle/Contents/Resources/proxy_gpu_tasks_fyl.py"
/usr/bin/install -m 600 "$source_dir/proxy_lease_fyl.py" "$bundle/Contents/Resources/proxy_lease_fyl.py"
/usr/bin/install -m 600 "$source_dir/proxy_sync_fyl.py" "$bundle/Contents/Resources/proxy_sync_fyl.py"
/usr/bin/install -m 644 "$source_dir/proxy_ports.conf" "$bundle/Contents/Resources/proxy_ports.conf"
/usr/bin/install -m 644 "$source_dir/ServerProxy.icns" "$bundle/Contents/Resources/ServerProxy.icns"
cat > "$bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
    <key>CFBundleDisplayName</key><string>服务器代理</string>
    <key>CFBundleName</key><string>服务器代理</string>
    <key>CFBundleIdentifier</key><string>local.fyl.server-proxy.v43</string>
    <key>CFBundleExecutable</key><string>ServerProxy</string>
    <key>CFBundleIconFile</key><string>ServerProxy</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>4.70.1</string>
    <key>CFBundleVersion</key><string>90</string>
    <key>LSUIElement</key><true/>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
</dict>
</plist>
PLIST
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$bundle/Contents/MacOS/ServerProxyAskpass"
/usr/bin/codesign --force --sign - "$bundle/Contents/MacOS/ServerProxyWatch"
/usr/bin/codesign --force --sign - "$bundle"
/usr/bin/codesign --verify --deep --strict --all-architectures "$bundle"
/usr/bin/ditto "$bundle" "$app"
/usr/bin/touch "$app"
