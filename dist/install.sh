#!/bin/sh
# WWG 的 Linux 安装脚本：安装、升级、卸载。用法见下面的 usage，说明见 docs/install.md。
# 只用 POSIX sh。全部动作在最后一行的 main 里开始，所以下载到一半中断时什么也不会执行。
set -eu

BIN=/usr/local/bin
UNITS=/etc/systemd/system
RELEASES=https://github.com/Neet-NXO/WWG/releases

usage() {
    cat <<'END'
用法：install.sh [选项] [wwg] [wwg-ctl] [wwg-relay]

安装或升级指定的程序：wwg 是成员，wwg-ctl 是控制器，wwg-relay 是独立中继。
不写程序名时，升级本机已有的；一个都没有就安装 wwg。

  --from 目录或网址    从这里取安装文件。默认先用脚本旁边的，没有再从 GitHub 下载
  --version 版本       下载指定的版本，例如 0.1.0
  --no-start           只放好文件，不启动也不重启服务
  --uninstall          卸载。不写程序名时卸载全部，保留身份和设置
  --purge              卸载，并删除成员和中继的身份与设置
END
}

# 升级时可能正通过隧道登录，连接断开后写不出字也要继续做完，所以不理会输出失败。
say() { printf '%s\n' "$*" || :; }
warn() { say "注意：$*"; }
die() {
    printf '%s\n' "$*" >&2 || :
    exit 1
}
have() { command -v "$1" > /dev/null 2>&1; }
running() { [ "$systemd" = 1 ] && systemctl is-active --quiet "$1"; }
# 启动不了，正在反复重试。
stuck() { [ "$systemd" = 1 ] && [ "$(systemctl is-active "$1")" = activating ]; }

# 取一个文件：$1 来源（目录或网址），$2 文件名，$3 存到哪里
fetch() {
    case $1 in
        http://* | https://*)
            if have curl; then
                curl -fsSL --retry 3 --connect-timeout 15 -o "$3" "$1/$2"
            elif have wget; then
                wget -q -T 15 -O "$3" "$1/$2"
            else
                die "需要 curl 或 wget"
            fi
            ;;
        *) cp "$1/$2" "$3" ;;
    esac
}

# 程序的版本，例如“0.1.0 (bf328cf)”。
version_of() { "$1" --version 2> /dev/null | cut -d ' ' -f 2- || :; }

# 程序在本机能不能运行。glibc 太旧，或者系统用的不是 glibc 时会失败。
works() { "$1/wwg" help > /dev/null 2>&1; }

# 取得安装文件，目录放进变量 src
obtain() {
    if [ -z "$from" ]; then
        here=$(dirname "$0")
        # 经管道运行时 $0 是 sh，不是文件。
        if [ -f "$0" ] && { [ -d "$here/systemd" ] && [ -f "$here/wwg" ] || [ -f "$here/SHA256SUMS" ]; }; then
            from=$here
        elif [ -n "$version" ]; then
            from=$RELEASES/download/v${version#v}
        else
            from=$RELEASES/latest/download
        fi
    fi
    if [ -f "$from/wwg" ] && [ -d "$from/systemd" ]; then
        src=$from
        works "$src" || die "$src 里的程序在本机运行不了。请换用文件名带 $arch-musl 的安装包"
        return
    fi
    say "从 $from 取安装文件"
    fetch "$from" SHA256SUMS "$stage/SHA256SUMS" || die "取不到 $from/SHA256SUMS。版本可能还没有公开，或者网络不通"
    # 先试处理器占用较低的 glibc 版，运行不了再换静态的 musl 版。
    for libc in gnu musl; do
        name=wwg-linux-$arch-$libc
        fetch "$from" "$name.tar.gz" "$stage/$name.tar.gz" || die "取不到 $from/$name.tar.gz"
        want=$(awk -v f="$name.tar.gz" '$2 == f { print $1 }' "$stage/SHA256SUMS")
        got=$(sha256sum "$stage/$name.tar.gz" | cut -d ' ' -f 1)
        [ "$want" = "$got" ] || die "$name.tar.gz 的校验和不对，没有安装"
        tar -xzo -f "$stage/$name.tar.gz" -C "$stage"
        src=$stage/$name
        if works "$src"; then return; fi
    done
    die "程序在本机运行不了，没有安装"
}

# 服务启动以后是否正常：在运行，而且答复命令。
healthy() {
    probe=status
    [ "$1" = wwg-ctl ] && probe=settings
    i=0
    while [ $i -lt 50 ]; do
        if running "$1" && "$BIN/$1" $probe > /dev/null 2>&1; then return 0; fi
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}

# 换上新文件。都是先放在同一个文件系统里再改名，运行中的程序不受影响，任何时刻看到的都是完整的文件。
place() {
    for f in "$BIN/$1" "$UNITS/$1.service"; do
        if [ -e "$f" ]; then cp -p "$f" "$stage/old-${f##*/}"; fi
    done
    cp "$src/$1" "$stage/new"
    chmod 755 "$stage/new"
    mv -f "$stage/new" "$BIN/$1"
    [ "$systemd" = 1 ] || return 0
    cp "$src/systemd/$1.service" "$UNITS/.$1.service.new"
    chmod 644 "$UNITS/.$1.service.new"
    mv -f "$UNITS/.$1.service.new" "$UNITS/$1.service"
    if have restorecon; then restorecon "$BIN/$1" "$UNITS/$1.service" || :; fi
}

# 新版本起不来时换回原来的。
restore() {
    mv -f "$stage/old-$1" "$BIN/$1"
    if [ -e "$stage/old-$1.service" ]; then
        cp "$stage/old-$1.service" "$UNITS/.$1.service.new"
        mv -f "$UNITS/.$1.service.new" "$UNITS/$1.service"
    fi
    systemctl daemon-reload
    systemctl restart "$1" 2> /dev/null || :
    if healthy "$1"; then
        say "$1 的新版本启动不了，已换回原来的版本并恢复运行"
    else
        say "$1 的新版本启动不了，换回原来的版本后也没有恢复"
    fi
    say "  原因见：journalctl -u $1 -n 50"
}

setup() {
    mkdir -p "$BIN"
    # 不放在 /tmp：那里可能不允许运行程序，也不在同一个文件系统。
    stage=$(mktemp -d "$BIN/.wwg-install.XXXXXX")
    trap 'rm -rf "${stage:?}"' EXIT
    trap 'exit 1' INT TERM HUP
    obtain

    # 从这里开始要做完：断开的可能正是经过隧道的这个登录。
    trap '' HUP PIPE
    active='' fresh='' stuck=''
    for c in $list; do
        if running "$c"; then active="$active $c"; fi
        if stuck "$c"; then stuck="$stuck $c"; fi
        if [ "$systemd" = 1 ] && [ ! -e "$UNITS/$c.service" ]; then fresh="$fresh $c"; fi
        place "$c"
    done
    if [ "$systemd" = 1 ]; then systemctl daemon-reload; fi

    failed=''
    for c in $list; do
        now=$(version_of "$BIN/$c")
        if [ -e "$stage/old-$c" ]; then now="$(version_of "$stage/old-$c") → $now"; fi
        case " $active $fresh $stuck " in
            *" $c "*) ;;
            *)
                say "$c 已更新，没有启动：$now"
                continue
                ;;
        esac
        if [ "$start" = 0 ]; then
            say "$c 已放好，没有启动：$now"
            continue
        fi
        case " $active " in
            *" $c "*)
                systemctl restart "$c" 2> /dev/null || :
                if healthy "$c"; then
                    say "$c 已升级并重新启动：$now"
                else
                    restore "$c"
                    failed="$failed $c"
                fi
                ;;
            *)
                done=已更新
                case " $fresh " in
                    *" $c "*)
                        done=已安装
                        systemctl enable --quiet "$c" 2> /dev/null || :
                        ;;
                esac
                systemctl start "$c" 2> /dev/null || :
                if [ "$c" = wwg-ctl ] && [ ! -e /var/lib/wwg-ctl/site.json ]; then
                    say "$c $done：$now。建立网络后就可以启动"
                elif healthy "$c"; then
                    say "$c $done并启动：$now"
                else
                    say "$c $done，但没有启动成功：$now。原因见：journalctl -u $c -n 50"
                    failed="$failed $c"
                fi
                ;;
        esac
    done
    next
    [ -z "$failed" ] || exit 1
}

# 接下来要做什么。只对新装的说。
next() {
    # 有的系统，sudo 不在 /usr/local/bin 里找程序。
    at=''
    if grep -qsE '^[^#]*secure_path' /etc/sudoers && ! grep -sE '^[^#]*secure_path' /etc/sudoers | grep -q "$BIN"; then at=$BIN/; fi
    if [ "$systemd" = 0 ]; then
        warn "本机没有运行 systemd。请自己安排开机运行：wwg up、wwg-ctl run、wwg-relay up"
        return
    fi
    for c in $fresh; do
        say ""
        case $c in
            wwg)
                if [ ! -c /dev/net/tun ] && ! modprobe tun 2> /dev/null; then
                    warn "没有 /dev/net/tun，建立不了虚拟网卡。在容器里运行时，请在宿主机上放行它"
                fi
                say "加入控制器管理的网络（按提示粘贴加入码）："
                say "  sudo ${at}wwg join --name 设备名"
                say "或者两台设备直连，不要控制器：一台运行第一条，另一台运行第二条，粘贴第一台给出的加入码"
                say "  sudo ${at}wwg listen"
                say "  sudo ${at}wwg connect"
                ;;
            wwg-relay)
                say "加入网络（按提示粘贴加入码），然后在控制器上批准它当中继："
                say "  sudo ${at}wwg-relay join --name 设备名"
                say "  sudo ${at}wwg-ctl relay approve 设备名"
                ;;
            wwg-ctl)
                if [ -e /var/lib/wwg-ctl/site.json ]; then continue; fi
                say "建立网络，再取得加入码："
                say "  sudo ${at}wwg-ctl init --host 本机的域名或公网地址"
                say "  sudo systemctl start wwg-ctl"
                say "  sudo ${at}wwg-ctl code"
                ;;
        esac
    done
}

remove() {
    # 断开的可能正是运行这个脚本的登录，也要做完。
    trap '' HUP PIPE
    for c in $list; do
        if [ ! -e "$BIN/$c" ] && [ ! -e "$UNITS/$c.service" ]; then
            say "$c 没有安装"
            continue
        fi
        if [ "$purge" = 1 ] && [ "$c" != wwg-ctl ] && running "$c"; then
            timeout 10 "$BIN/$c" leave > /dev/null 2>&1 || :
        fi
        if [ "$systemd" = 1 ] && [ -e "$UNITS/$c.service" ]; then
            # 停止时程序会还原路由、防火墙规则和 DNS。
            systemctl disable --quiet --now "$c" || :
            rm -f "${UNITS:?}/${c:?}.service"
            systemctl daemon-reload
            systemctl reset-failed "$c" 2> /dev/null || :
        fi
        # 之前崩溃过的话，可能还留着。
        if [ "$c" = wwg ] && [ -x "$BIN/wwg" ]; then "$BIN/wwg" clean > /dev/null 2>&1 || :; fi
        rm -f "${BIN:?}/${c:?}"
        if [ ! -e "/var/lib/$c" ]; then
            say "$c 已卸载"
        elif [ "$purge" = 1 ] && [ "$c" != wwg-ctl ]; then
            # 以动态用户运行的服务，/var/lib 下是指向 /var/lib/private 的链接。
            rm -rf "/var/lib/${c:?}" "/var/lib/private/${c:?}" "${UNITS:?}/${c:?}.service.d"
            say "$c 已卸载，身份和设置已删除"
        else
            say "$c 已卸载，身份和设置还在 /var/lib/$c"
        fi
        if [ "$purge" = 1 ] && [ "$c" = wwg-ctl ] && [ -e /var/lib/wwg-ctl ]; then
            say "  里面是整个网络的签名私钥，删除后所有成员都要重新加入，所以没有自动删除。"
            say "  确实不要了，请自己删除 /var/lib/wwg-ctl 和 /var/lib/private/wwg-ctl"
        fi
    done
}

main() {
    from='' version='' start=1 uninstall=0 purge=0 list=''
    while [ $# -gt 0 ]; do
        case $1 in
            --from | --version)
                [ $# -ge 2 ] || die "$1 后面缺少值"
                if [ "$1" = --from ]; then from=${2%/}; else version=$2; fi
                shift
                ;;
            --no-start) start=0 ;;
            --uninstall) uninstall=1 ;;
            --purge) uninstall=1 purge=1 ;;
            -h | --help)
                usage
                return
                ;;
            wwg | wwg-ctl | wwg-relay) list="$list $1" ;;
            *) die "不认识的参数：$1。运行 install.sh --help 查看用法" ;;
        esac
        shift
    done

    [ "$(uname -s)" = Linux ] || die "这个脚本只用于 Linux"
    case $(uname -m) in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "还不支持这种处理器：$(uname -m)" ;;
    esac
    [ "$(id -u)" = 0 ] || die "需要管理员权限，请用 sudo 运行"
    systemd=0
    if [ -d /run/systemd/system ]; then systemd=1; fi

    if [ -z "$list" ]; then
        for c in wwg wwg-ctl wwg-relay; do
            if [ -e "$BIN/$c" ]; then list="$list $c"; fi
        done
    fi
    if [ $uninstall = 1 ]; then
        [ -n "$list" ] || die "本机没有安装 WWG"
        remove
    else
        list=${list:-wwg}
        setup
    fi
}

main "$@"
