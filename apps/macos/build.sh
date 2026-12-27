#!/bin/bash
# 在 Mac 上编译 WWG 的 macOS 应用，做出 dmg，苹果芯片和 Intel 通用。要有 Xcode、Rust 和 Node。
#
#     apps/macos/build.sh        结果是 target/out/WWG.dmg
#
# 用的是自签名（ad-hoc），没有公证，别的 Mac 第一次打开时要在系统设置里允许，见“打不开时看这里.txt”。
# 设 WWG_WEB=ready 跳过网页控制台的编译，WWG_PROFILE=release 编译得快一些。
set -euo pipefail
cd "$(dirname "$0")/../.."
here=apps/macos
out=target/out
app=target/macos/dmg/WWG.app
profile=${WWG_PROFILE-dist}
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)

if [ "${WWG_WEB-}" != ready ]; then (cd web && npm ci && npm run build); fi

rm -rf target/macos
mkdir -p "$out" "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"

export MACOSX_DEPLOYMENT_TARGET=13.0
bins=() guis=()
for arch in arm64 x86_64; do
    triple=${arch/arm64/aarch64}-apple-darwin
    rustup target add "$triple"
    cargo build --locked --profile "$profile" -p wwg-node --bin wwg --target "$triple"
    bins+=("target/$triple/$profile/wwg")
    swiftc -O -whole-module-optimization -parse-as-library -swift-version 5 -module-name WWG \
        -target "$arch-apple-macos13.0" -o "target/macos/WWG-$arch" "$here"/Sources/*.swift
    guis+=("target/macos/WWG-$arch")
done
lipo -create "${bins[@]}" -output "$app/Contents/Helpers/wwg"
lipo -create "${guis[@]}" -output "$app/Contents/MacOS/WWG"
sed "s/VERSION/$version/" "$here/Info.plist" > "$app/Contents/Info.plist"
cp LICENSE "$app/Contents/Resources"

set=target/macos/WWG.iconset
mkdir "$set"
for n in 16 32 128 256 512; do
    sips -z $n $n "$here/icon.png" --out "$set/icon_${n}x$n.png" > /dev/null
    sips -z $((n * 2)) $((n * 2)) "$here/icon.png" --out "$set/icon_${n}x$n@2x.png" > /dev/null
done
iconutil -c icns "$set" -o "$app/Contents/Resources/WWG.icns"

codesign -f -s - --identifier io.github.neet-nxo.wwg.daemon "$app/Contents/Helpers/wwg"
codesign -f -s - "$app"
codesign --verify --strict --deep "$app"

cp "$here/打不开时看这里.txt" target/macos/dmg
ln -s /Applications target/macos/dmg/Applications
# 偶尔会因为系统正在为新文件建索引而忙，再试就好。
for i in 1 2 3 4 5; do
    hdiutil create -quiet -volname WWG -srcfolder target/macos/dmg -fs HFS+ -format ULMO -ov "$out/WWG.dmg" && break
    [ "$i" != 5 ] || exit 1
    sleep 3
done
ls -lh "$out/WWG.dmg"
