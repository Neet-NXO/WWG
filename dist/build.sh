#!/bin/sh
# 编译并打包本机处理器架构的 Linux 程序。
#
#     dist/build.sh [gnu] [musl]        默认两种都做，结果在 target/out/
#
# gnu 版处理器占用较低，但要求系统的 glibc 不低于编译环境的版本。想让它在旧系统上也能运行，就在旧系统里编译：
# 设 WWG_IMAGE 为一个容器镜像，例如 quay.io/pypa/manylinux_2_28_x86_64，本机的 Rust 会挂进去用。
# musl 版不依赖任何系统库，需要 musl-gcc。
#
# 有网页时先编译网页，要用 npm；已经编译好的话设 WWG_WEB=ready 跳过。
set -eu
cd "$(dirname "$0")/.."

arch=$(uname -m)
out=target/out
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
WWG_COMMIT=${WWG_COMMIT-$(git rev-parse --short=7 HEAD)}
export WWG_COMMIT

if [ -f web/package.json ] && [ "${WWG_WEB-}" != ready ]; then
    (cd web && npm ci && npm run build)
fi

mkdir -p "$out"
rm -f target/out/*.tar.gz target/out/install.sh target/out/SHA256SUMS
[ $# -gt 0 ] || set -- gnu musl
for libc in "$@"; do
    triple=$arch-unknown-linux-$libc
    name=wwg-linux-$arch-$libc
    set -- build --locked --profile dist -p wwg-node --target "$triple"
    if [ "$libc" = gnu ] && [ -n "${WWG_IMAGE-}" ]; then
        cargo fetch --locked --target "$triple"
        # 用单独的目录：编译脚本是在容器里链接的，不能和外面的混用。
        # shellcheck disable=SC2016 # $PATH 和 $@ 留给容器里的 sh 展开
        docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
            -v "${CARGO_HOME:-$HOME/.cargo}:/cargo" -v "${RUSTUP_HOME:-$HOME/.rustup}:/rustup:ro" \
            -e HOME=/tmp -e CARGO_HOME=/cargo -e RUSTUP_HOME=/rustup \
            -e CARGO_NET_OFFLINE=true -e CARGO_TARGET_DIR=/src/target/old -e WWG_COMMIT \
            "$WWG_IMAGE" sh -c 'PATH="/cargo/bin:$PATH" exec cargo "$@"' cargo "$@"
        bin=target/old/$triple/dist
    else
        cargo "$@"
        bin=target/$triple/dist
    fi

    stage=$(mktemp -d)
    mkdir "$stage/$name"
    cp "$bin/wwg" "$bin/wwg-ctl" "$bin/wwg-relay" dist/install.sh docs/install.md LICENSE "$stage/$name"
    cp -r dist/systemd "$stage/$name"
    echo "$version $WWG_COMMIT" > "$stage/$name/VERSION"
    # 同样的程序打出的包逐字节相同。
    tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$(git log -1 --format=%ct)" \
        -c "$name" | gzip -9n > "$out/$name.tar.gz"
    rm -rf "${stage:?}"
done
cp dist/install.sh "$out"
cd "$out"
sha256sum -- *.tar.gz install.sh | tee SHA256SUMS
