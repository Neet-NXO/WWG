#!/bin/bash
# 把 Rust 部分编译成安卓的库，放到 app/src/main/jniLibs。用法：native.sh <arm64-v8a | armeabi-v7a | x86_64>…
# 平时由 Gradle 调用。要有 NDK（环境变量 ANDROID_NDK_HOME）和对应的 Rust 目标。
set -euo pipefail
cd "$(dirname "$0")"
api=26 # 与 minSdk 相同
bin=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
profile=${WWG_PROFILE-dist}
for abi; do
    case $abi in
    arm64-v8a) target=aarch64-linux-android clang=$target ;;
    armeabi-v7a) target=armv7-linux-androideabi clang=armv7a-linux-androideabi ;;
    x86_64) target=x86_64-linux-android clang=$target ;;
    *) echo "不认识的架构：$abi" >&2 && exit 1 ;;
    esac
    cc=$bin/$clang$api-clang
    under=${target//-/_}
    env "CC_$under=$cc" "CXX_$under=$cc++" "AR_$under=$bin/llvm-ar" "CARGO_TARGET_${under^^}_LINKER=$cc" \
        cargo build --locked --manifest-path ../Cargo.toml -p wwg-android --profile "$profile" --target "$target"
    install -D "../target/$target/$profile/libwwg.so" "app/src/main/jniLibs/$abi/libwwg.so"
done
