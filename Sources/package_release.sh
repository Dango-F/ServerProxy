#!/bin/bash
# 从同一份公开版应用生成一对 GitHub Release 附件。
set -euo pipefail
app="${1:-}"
out="${2:-}"
if [[ ! -d "$app/Contents" || -z "$out" ]]; then
    echo '用法：/bin/bash Sources/package_release.sh <应用路径> <输出目录>' >&2
    exit 2
fi

plist="$app/Contents/Info.plist"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")
[[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]]
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" == local.fyl.server-proxy.v43 ]]
/usr/bin/codesign --verify --deep --strict --all-architectures "$app"
for exe in ServerProxy ServerProxyAskpass ServerProxyWatch; do
    archs=" $(/usr/bin/lipo -archs "$app/Contents/MacOS/$exe") "
    [[ "$archs" == *" arm64 "* && "$archs" == *" x86_64 "* ]]
done

base="ServerProxy-$version-universal"
mkdir -p "$out"
for target in "$out/$base.dmg" "$out/$base.zip"; do
    if [[ -e "$target" || -L "$target" ]]; then
        echo "已存在，请使用新的输出目录：$target" >&2
        exit 1
    fi
done

work=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf "$work"' EXIT
stage="$work/image.noindex"
mkdir "$stage"
/usr/bin/ditto --norsrc --noextattr --noacl "$app" "$stage/服务器代理.app"
/usr/bin/codesign --verify --deep --strict --all-architectures "$stage/服务器代理.app"
/usr/bin/ditto -c -k --keepParent --norsrc --noextattr --noacl "$stage/服务器代理.app" "$work/$base.zip"
/usr/bin/unzip -tq "$work/$base.zip"
ln -s /Applications "$stage/Applications"
/usr/bin/hdiutil create -quiet -volname "服务器代理" -srcfolder "$stage" -fs HFS+ -format UDZO "$work/$base.dmg"
/usr/bin/hdiutil verify -quiet "$work/$base.dmg"
mv "$work/$base.dmg" "$work/$base.zip" "$out/"
(cd "$out" && /usr/bin/shasum -a 256 "$base.dmg" "$base.zip")
