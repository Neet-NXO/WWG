#!/bin/bash
# 冒充别的平台的 C 编译器和 ar，只产生空文件：本机没有它们，但 cargo check、clippy 只看 Rust 代码，用不着真的编译。
[[ " $* " == *" --version "* ]] && { echo "clang version 18.0.0"; exit; }
for ((i = 1; i <= $#; i++)); do
    [ "${!i}" != -o ] || { j=$((i + 1)); : > "${!j}"; }
    [[ "${!i}" != *.a ]] || printf '!<arch>\n' > "${!i}"
done
