#!/bin/sh
# 编译并打包 Linux 程序，做出安装脚本要用的全部文件，放在 target/out。
#
#     dist/build.sh [种类…]
#
# 种类：
#     gnu musl                    本机处理器架构的两种，默认都做
#     x86_64-gnu aarch64-musl …   写明架构。在 x86-64 的机器上可以编译 ARM64 的，要用 Docker
#     all                         x86-64 和 ARM64 各两种，发布时用
#
# gnu 版处理器占用较低，但要求系统的 glibc 不低于编译环境的版本。想让它在旧系统上也能运行，就在旧系统里编译：
# 设 WWG_IMAGE 为一个容器镜像，例如 quay.io/pypa/manylinux_2_28_x86_64，本机的 Rust 会挂进去用。
# musl 版不依赖任何系统库，需要 musl-gcc。
#
# 另外把安装脚本和这些安装包放进 wwg-linux-offline.zip，解压后安装不用访问网络。要用 Python 3。
#
# 先编译网页，要用 npm；已经编译好的话设 WWG_WEB=ready 跳过。
set -eu
cd "$(dirname "$0")/.."

host=$(uname -m)
out=target/out
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
WWG_COMMIT=${WWG_COMMIT-$(git rev-parse --short=7 HEAD)}
export WWG_COMMIT

# 为 ARM64 编译的镜像：里面是 x86-64 的编译器，gnu 版同样只要求 glibc 2.28。写明内容的散列，不会悄悄变。
cross_gnu=ghcr.io/rust-cross/manylinux_2_28-cross@sha256:8cfd6fa16ebc7e886533d523f716e8a0bcbbb990c32f40b8bd7b2d8263eea756
cross_musl=ghcr.io/rust-cross/rust-musl-cross@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4

[ $# -gt 0 ] || set -- gnu musl
[ "$*" != all ] || set -- x86_64-gnu x86_64-musl aarch64-gnu aarch64-musl

if [ "${WWG_WEB-}" != ready ]; then
    (cd web && npm ci && npm run build)
fi

mkdir -p "$out"
rm -f target/out/*.tar.gz target/out/*.zip target/out/install.sh target/out/VERSION target/out/SHA256SUMS
for kind in "$@"; do
    case $kind in *-*) ;; *) kind=$host-$kind ;; esac
    arch=${kind%-*} libc=${kind#*-}
    triple=$arch-unknown-linux-$libc
    name=wwg-linux-$arch-$libc
    image='' compiler=''
    if [ "$arch" != "$host" ]; then
        if [ "$libc" = gnu ]; then image=$cross_gnu; else image=$cross_musl; fi
        compiler=$triple-gcc
    elif [ "$libc" = gnu ]; then
        image=${WWG_IMAGE-}
    fi
    set -- build --locked --profile dist -p wwg-node --target "$triple"
    if [ -n "$image" ]; then
        cargo fetch --locked --target "$triple"
        if [ -n "$compiler" ]; then
            t=$(echo "$triple" | tr - _)
            compiler="-e CC_$t=$compiler -e CARGO_TARGET_$(echo "$t" | tr '[:lower:]' '[:upper:]')_LINKER=$compiler"
        fi
        # 用单独的目录：编译脚本是在容器里链接的，不能和外面的混用。
        # shellcheck disable=SC2016,SC2086 # $PATH 和 $@ 留给容器里的 sh 展开；compiler 是几个参数
        docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
            -v "${CARGO_HOME:-$HOME/.cargo}:/cargo" -v "${RUSTUP_HOME:-$HOME/.rustup}:/rustup:ro" \
            -e HOME=/tmp -e CARGO_HOME=/cargo -e RUSTUP_HOME=/rustup $compiler \
            -e CARGO_NET_OFFLINE=true -e "CARGO_TARGET_DIR=/src/target/$name" -e WWG_COMMIT \
            "$image" sh -c 'PATH="/cargo/bin:$PATH" exec cargo "$@"' cargo "$@"
        bin=target/$name/$triple/dist
    else
        cargo "$@"
        bin=target/$triple/dist
    fi

    stage=$(mktemp -d)
    mkdir "$stage/$name"
    cp "$bin/wwg" dist/install.sh docs/install.md LICENSE "$stage/$name"
    cp -r dist/systemd "$stage/$name"
    echo "$version $WWG_COMMIT" > "$stage/$name/VERSION"
    # 同样的程序打出的包逐字节相同。
    tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$(git log -1 --format=%ct)" \
        -c "$name" | gzip -9n > "$out/$name.tar.gz"
    rm -rf "${stage:?}"
done
cp dist/install.sh "$out"
echo "$version $WWG_COMMIT" > "$out/VERSION"
time=$(git log -1 --format=%ct)
cd "$out"
sha256sum -- *.tar.gz install.sh VERSION > SHA256SUMS
# 离线安装包：里面的安装脚本看到旁边有 SHA256SUMS，就只用这个目录里的文件。
python3 - "wwg-$version-linux" "$time" ../../dist/offline.txt << 'END'
import sys, time, zipfile
from pathlib import Path

top, when, readme = sys.argv[1], time.gmtime(int(sys.argv[2]))[:6], Path(sys.argv[3])
files = {"README.txt": readme} | {p.name: p for p in sorted(Path().iterdir()) if p.suffix != ".zip"}
with zipfile.ZipFile("wwg-linux-offline.zip", "w") as z:
    for name, p in files.items():
        info = zipfile.ZipInfo(f"{top}/{name}", when)
        info.external_attr = (0o100755 if name == "install.sh" else 0o100644) << 16
        z.writestr(info, p.read_bytes())
END
sha256sum -- *.zip >> SHA256SUMS
cat SHA256SUMS
