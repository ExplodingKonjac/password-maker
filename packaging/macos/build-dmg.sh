#!/usr/bin/env bash
set -euo pipefail

version=${1:?Usage: build-dmg.sh VERSION RUST_TARGET}
target=${2:?Usage: build-dmg.sh VERSION RUST_TARGET}
case "$target" in
    aarch64-apple-darwin) arch=arm64 ;;
    x86_64-apple-darwin) arch=x86_64 ;;
    *) printf 'Unsupported macOS target: %s\n' "$target" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/../.."
plist=packaging/macos/Info.plist
deployment_target=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$plist")
MACOSX_DEPLOYMENT_TARGET="$deployment_target" cargo build --release --locked --target "$target"

workdir=$(mktemp -d "${TMPDIR:-/tmp}/password-maker.XXXXXXXX")
trap 'rm -rf "$workdir"' EXIT

stage="$workdir/dmg"
app="$stage/Password Maker.app"
contents="$app/Contents"
iconset="$workdir/password-maker.iconset"
mkdir -p "$contents/MacOS" "$contents/Resources" "$iconset" dist
install -m 755 "target/$target/release/password-maker" "$contents/MacOS/password-maker"
cp LICENSE "$contents/Resources/LICENSE"
cp "$plist" "$contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$contents/Info.plist"

icon=ui/assets/password-maker-icon.png
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$icon" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    retina=$((size * 2))
    sips -z "$retina" "$retina" "$icon" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$contents/Resources/password-maker.icns"

codesign --force --deep --sign - "$app"
ln -s /Applications "$stage/Applications"
hdiutil create -volname "Password Maker" -srcfolder "$stage" -fs HFS+ -format UDZO -ov \
    "dist/password-maker-$version-macos-$arch.dmg"
