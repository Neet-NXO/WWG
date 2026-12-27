#!/bin/bash
# 在本机跑全部检查，做出安装包。仓库不用 GitHub Actions，合并之前自己跑一遍。只能在 Linux 上用。
#
#     tests/check.sh                 全部步骤
#     tests/check.sh lint unit       只跑写出来的几步
#
# 步骤：
#     web       网页：类型检查、编译、单元测试，用浏览器操作每个页面
#     lint      代码格式、shell 脚本、clippy
#     unit      全部 Rust 测试
#     api       管理接口与 NetBird 的接口定义逐字段核对
#     mesh      多机检查：在网络命名空间里真实组网，要管理员权限
#     ipv6      本机内核没有 IPv6 时，在虚拟机里补跑与 IPv6 有关的多机检查，要 Ubuntu 24.04
#     cross     能不能编译到 ARM64 和 Windows；macOS 和安卓只查 Rust 代码
#     android   安卓应用：代码检查、单元测试，编出测试签名的 apk。要有安卓 SDK，见 docs/android.md；没有时跳过
#     package   编译并打包本机架构的安装文件，放在 target/out
#     install   在 Debian 13 和 Ubuntu 22.04 的容器里安装、升级、换回旧版、卸载 target/out 里的文件
#
# 只有写出来才跑的：
#     release   和 package 一样，但 x86-64 和 ARM64 都编译，target/out 里就是发布时要上传的全部文件。要在 x86-64 的机器上跑
#
# 第一次用时先装工具：tests/check.sh tools（Debian、Ubuntu）。另外要有 Rust、Node 22、Docker，
# 以及网页测试用的浏览器：cd web && npx playwright install --with-deps chromium
set -euo pipefail
cd "$(dirname "$0")/.."
self=$PWD/tests/check.sh
export CARGO_INCREMENTAL=0

root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

tools() {
    root apt-get update
    root apt-get install -y --no-install-recommends \
        shellcheck python3 python3-yaml python3-jsonschema curl openssl \
        iproute2 nftables iptables iputils-ping \
        musl-tools gcc-aarch64-linux-gnu libc6-dev-arm64-cross gcc-mingw-w64-x86-64-posix
    rustup target add "$(uname -m)-unknown-linux-musl" aarch64-unknown-linux-{gnu,musl} x86_64-pc-windows-gnu \
        aarch64-apple-darwin aarch64-linux-android
}

web() { (cd web && npm ci && npm test); }

lint() {
    cargo fmt --check
    shellcheck dist/*.sh tests/*.sh tests/*/*.sh apps/*/*.sh
    cargo clippy --workspace --all-targets --locked -- -D warnings
}

unit() { cargo test --workspace --locked; }

api() {
    cargo build --locked -p wwg-api --example dev
    python3 tests/api/test_openapi.py target/debug/examples/dev
}

mesh() {
    cargo build --release --locked -p wwg-node -p wwg-sim --bins --examples
    root env WWG_NODE="$PWD/target/release" WWG_BIN="$PWD/target/release" python3 tests/net/test_mesh.py -j 2
}

ipv6() {
    if [ -e /proc/sys/net/ipv6 ]; then
        echo "本机有 IPv6，mesh 已经都查过了"
        return
    fi
    cargo build --release --locked -p wwg-node -p wwg-sim --bins --examples
    [ -e /var/tmp/wwg-ipv6-vm/kernel ] || root tests/net/vm.sh setup
    # 虚拟机里 /tmp 和 /run 是空的，仓库不能放在那里。
    root tests/net/vm.sh run "cd '$PWD'; WWG_NODE=target/release WWG_BIN='$PWD/target/release' \
        python3 tests/net/test_mesh.py -j 1 ipv6 direct roam exit_dns public_ip public_ip_tap"
}

cross() {
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
        cargo build --workspace --all-targets --locked --target aarch64-unknown-linux-gnu
    cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
    for t in aarch64-apple-darwin aarch64-linux-android; do
        env "CC_${t//-/_}=$PWD/tests/stub-cc.sh" "AR_${t//-/_}=$PWD/tests/stub-cc.sh" \
            cargo clippy -p wwg-node -p wwg-android --locked --target "$t" -- -D warnings
    done
}

android() {
    if [ ! -d "${ANDROID_HOME-}" ]; then
        echo "没有安卓 SDK（ANDROID_HOME），跳过"
        return
    fi
    rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
    (cd android && ./gradlew --console=plain lintRelease testDebugUnitTest assembleRelease)
}

# 在 glibc 2.28 的环境里编译，产物在 Debian 10、Ubuntu 20.04、RHEL 8 以上都能运行。
export WWG_IMAGE=${WWG_IMAGE-quay.io/pypa/manylinux_2_28_$(uname -m):2026.12.26-1}
package() { dist/build.sh; }
release() { dist/build.sh all; }

install() {
    for image in debian:13 ubuntu:22.04; do
        root tests/install/container.sh "$image"
    done
}

# 每一步都在新的 shell 里运行：写在 if 里的函数，set -e 不起作用。
if [ -n "${WWG_STEP-}" ]; then
    "$WWG_STEP"
    exit
fi

all=(web lint unit api mesh ipv6 cross android package install)
[ $# -gt 0 ] || set -- "${all[@]}"
for step; do
    [[ " tools ${all[*]} release " == *" $step "* ]] || { echo "没有这一步：$step。可以写：tools ${all[*]} release" >&2; exit 2; }
done
mkdir -p target/check
failed=()
for step; do
    log=target/check/$step.log
    echo "[$(date +%T)] $step…"
    SECONDS=0
    if WWG_STEP=$step "$self" > "$log" 2>&1; then
        echo "[$(date +%T)] $step 通过，$SECONDS 秒"
    else
        failed+=("$step")
        tail -n 40 "$log"
        echo "[$(date +%T)] $step 没有通过，$SECONDS 秒。全部输出在 $log"
    fi
done
if [ ${#failed[@]} -gt 0 ]; then
    echo "没有通过：${failed[*]}"
    exit 1
fi
echo "全部通过：$*"
