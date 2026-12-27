#!/bin/sh
# WWG 的 Linux 安装脚本：安装、设置、升级、卸载。用法见下面的 usage，说明见 docs/install.md。
# 这个脚本也编译在 wwg 里，`wwg upgrade` 运行的就是它。
# 只用 POSIX sh。全部动作在最后一行的 main 里开始，所以下载到一半中断时什么也不会执行。
set -eu

BIN=/usr/local/bin
UNITS=/etc/systemd/system
RELEASES=https://github.com/Neet-NXO/WWG/releases
# 三个角色的服务。先重启控制器和中继，成员才有地方可连。
ALL='wwg-ctl wwg-relay wwg'

usage() {
    cat << 'END'
用法：install.sh [选项] [角色] [命令…]

角色决定本机开机运行哪个服务，同一台机器可以先后装几个：
  member   成员设备，服务名 wwg
  ctl      控制器，自带中继和网页控制台，服务名 wwg-ctl
  relay    独立中继，服务名 wwg-relay
什么都不写时：装过就升级；第一次安装会问这台机器用来做什么，不在终端里运行时装成员。

命令是装好以后马上做的设置，写法与 wwg 的相同：
  install.sh ctl init --host 域名或地址 [--tls 443]    控制器：建立网络，给出加入码和网页控制台的网址
  install.sh join [加入码] [--name 设备名]             成员：加入控制器管理的网络
  install.sh listen [--host 域名或地址]                两台设备直连：本机监听，给出加入码
  install.sh connect [加入码]                          两台设备直连：连到监听的那台
  install.sh relay join [加入码] [--name 设备名]       中继：加入网络
不写加入码时会提示粘贴；写 - 时从标准输入读。

选项，写在最前面：
  --from 目录或网址   从这里取安装文件。默认先用脚本旁边的，没有再从 GitHub 下载
  --version 版本      下载指定的版本，例如 0.1.0
  --no-start          只放好文件，不启动也不重启服务
  --upgrade           只升级已经装好的；已经是最新版本时什么也不做
  --check             只看有没有新版本
  --uninstall         卸载后面写的角色，不写就全部卸载；保留身份和设置
  --purge             卸载，并删除成员和中继的身份与设置
END
}

say() { printf '%s\n' "$*" || :; }
warn() { say "注意：$*"; }
die() {
    printf '%s\n' "$*" >&2 || :
    exit 1
}
have() { command -v "$1" > /dev/null 2>&1; }
has() { case " $1 " in *" $2 "*) ;; *) return 1 ;; esac; }
running() { [ "$systemd" = 1 ] && systemctl is-active --quiet "$1"; }
# 启动不了，正在反复重试。
stuck() { [ "$systemd" = 1 ] && [ "$(systemctl is-active "$1")" = activating ]; }

# 运行某个服务的命令：tell wwg-ctl settings 就是 wwg ctl settings。
tell() {
    sub=${1#wwg}
    shift
    "$BIN/wwg" ${sub:+"${sub#-}"} "$@"
}

# 取一个文件：$1 来源（目录或网址），$2 文件名，$3 存到哪里
fetch() {
    case $1 in
        http://* | https://*)
            if have curl; then
                # 安装包有十几兆，在终端里显示进度。
                case $2 in *.tar.gz) if [ -t 2 ]; then set -- "$@" -#; fi ;; esac
                curl -fSL "${4:--s}" --retry 3 --connect-timeout 15 --speed-limit 1000 --speed-time 60 -o "$3" "$1/$2"
            elif have wget; then
                wget -q -T 30 -O "$3" "$1/$2"
            else
                die "需要 curl 或 wget"
            fi
            ;;
        *) cp "$1/$2" "$3" ;;
    esac
}

absent() {
    case $from in
        "$RELEASES"/*) die "取不到 $from/$1。没有这个版本，或者连不上 GitHub。连不上时请用离线安装包 wwg-linux-offline.zip" ;;
        *) die "取不到 $from/$1" ;;
    esac
}

# 程序的版本，例如“0.1.0 (bf328cf)”。
version_of() { "$1" --version 2> /dev/null | cut -d ' ' -f 2- || :; }
# 版本 $1 是不是比 $2 旧。
older() {
    printf '%s\n%s\n' "$1" "$2" | awk -F '[. ]' '
        { for (i = 1; i <= 3; i++) v[NR, i] = $i + 0 }
        END { for (i = 1; i <= 3; i++) if (v[1, i] != v[2, i]) exit !(v[1, i] < v[2, i]); exit 1 }'
}

# 程序在本机能不能运行。glibc 太旧，或者系统用的不是 glibc 时会失败。
works() { "$1/wwg" help > /dev/null 2>&1; }

# 从哪里取安装文件，放进变量 from
source_of() {
    [ -z "$from" ] || return 0
    here=$(dirname "$0")
    # 经管道运行时 $0 是 sh，不是文件。
    if [ -f "$0" ] && { [ -d "$here/systemd" ] && [ -f "$here/wwg" ] || [ -f "$here/SHA256SUMS" ]; }; then
        from=$here
    elif [ -n "$version" ]; then
        from=$RELEASES/download/v${version#v}
    else
        from=$RELEASES/latest/download
    fi
}

# 取得安装文件，目录放进变量 src
obtain() {
    if [ -f "$from/wwg" ] && [ -d "$from/systemd" ]; then
        src=$from
        works "$src" || die "$src 里的程序在本机运行不了。请换用文件名带 $arch-musl 的安装包"
        return
    fi
    say "从 $from 取安装文件"
    fetch "$from" SHA256SUMS "$stage/SHA256SUMS" || absent SHA256SUMS
    # 先试处理器占用较低的 glibc 版，运行不了再换静态的 musl 版。
    for libc in gnu musl; do
        name=wwg-linux-$arch-$libc
        # 只复制了其中一种的目录也能用。
        if [ -d "$from" ] && [ ! -e "$from/$name.tar.gz" ]; then continue; fi
        fetch "$from" "$name.tar.gz" "$stage/$name.tar.gz" || absent "$name.tar.gz"
        want=$(awk -v f="$name.tar.gz" '$2 == f { print $1 }' "$stage/SHA256SUMS")
        got=$(sha256sum "$stage/$name.tar.gz" | cut -d ' ' -f 1)
        [ "$want" = "$got" ] || die "$name.tar.gz 的校验和不对，没有安装"
        tar -xzo -f "$stage/$name.tar.gz" -C "$stage"
        src=$stage/$name
        if works "$src"; then return; fi
    done
    die "$from 里没有能在本机运行的程序，没有安装"
}

# 服务启动以后是否正常：在运行，而且答复命令。
healthy() {
    probe=status
    if [ "$1" = wwg-ctl ]; then probe=settings; fi
    i=0
    while [ $i -lt 50 ]; do
        if running "$1" && tell "$1" $probe > /dev/null 2>&1; then return 0; fi
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}

# 换上一个文件，原来的留在 stage 里：$1 新文件，$2 位置，$3 权限。内容相同时不动，返回 1。
# 先放在同一个文件系统里再改名，运行中的程序不受影响，任何时刻看到的都是完整的文件。
put() {
    if cmp -s "$1" "$2"; then return 1; fi
    if [ -e "$2" ]; then cp -p "$2" "$stage/old-${2##*/}"; fi
    cp "$1" "${2%/*}/.${2##*/}.new"
    chmod "$3" "${2%/*}/.${2##*/}.new"
    mv -f "${2%/*}/.${2##*/}.new" "$2"
    if have restorecon; then restorecon "$2" || :; fi
}

# 换回一个文件：$1 位置，$2 权限
back() {
    if [ -e "$stage/old-${1##*/}" ]; then
        mv "$stage/old-${1##*/}" "$stage/back"
        put "$stage/back" "$1" "$2" || :
    fi
}
# 新版本起不来：全部换回原来的。几个服务用的是同一个程序，所以要一起换。
restore() {
    say "$1 的新版本启动不了，原因见：journalctl -u $1 -n 50"
    back "$BIN/wwg" 755
    for s in $list; do back "$UNITS/$s.service" 644; done
    for s in $fresh; do rm -f "${UNITS:?}/${s:?}.service"; done
    systemctl daemon-reload
    for s in $active; do systemctl restart "$s" 2> /dev/null || :; done
    lost=''
    for s in $active; do healthy "$s" || lost="$lost $s"; done
    if [ -z "$lost" ]; then
        die "已换回原来的版本并恢复运行：$before"
    fi
    die "已换回原来的版本，但没有恢复运行：$lost"
}

# 服务文件换了，或者运行的还是旧程序，要重新启动。
stale() {
    if has "$changed" "$1"; then return 0; fi
    pid=$(systemctl show -p MainPID "$1")
    ! cmp -s "/proc/${pid#*=}/exe" "$BIN/wwg"
}

# 只升级时先看版本。没有要做的就返回 1。
newer() {
    [ -x "$BIN/wwg" ] || die "本机没有安装 WWG"
    fetch "$from" VERSION "$stage/VERSION" || absent VERSION
    new=$(sed 's/ \(.*\)/ (\1)/' "$stage/VERSION")
    # 查版本和下载之间可能正好发布了更新的，所以从这里起指定版本。
    if [ "$from" = "$RELEASES/latest/download" ]; then from=$RELEASES/download/v${new%% *}; fi
    if [ "$before" = "$new" ]; then
        say "已经是最新版本：$new"
        return 1
    fi
    if [ -z "$version" ] && older "$new" "$before"; then
        say "本机的版本 $before 比发布的 $new 新，没有改动。要换成它，请写明 --version ${new%% *}"
        return 1
    fi
    if [ $check = 1 ]; then
        say "可以换成 $new，本机现在是 $before"
        return 1
    fi
}

setup() {
    source_of
    before=''
    if [ -x "$BIN/wwg" ]; then before=$(version_of "$BIN/wwg"); fi
    if [ $check = 1 ]; then
        stage=$(mktemp -d)
    else
        mkdir -p "$BIN"
        # 不放在 /tmp：那里可能不允许运行程序，也不在同一个文件系统。
        stage=$(mktemp -d "$BIN/.wwg-install.XXXXXX")
    fi
    trap 'rm -rf "${stage:?}"' EXIT
    trap 'exit 1' INT TERM HUP
    if [ $upgrade = 1 ]; then newer || return 0; fi
    obtain
    # 从这里开始要做完：断开的可能正是经过隧道的这个登录。
    trap '' HUP PIPE
    if [ $upgrade = 1 ]; then
        # 交给新版本自带的脚本：它知道新版本要怎样装。
        set -- --from "$src"
        if [ $start = 0 ]; then set -- "$@" --no-start; fi
        sh "$src/install.sh" "$@"
        return
    fi

    active='' fresh='' again='' changed=''
    for s in $list; do
        if running "$s"; then active="$active $s"; elif stuck "$s"; then again="$again $s"; fi
        if [ "$systemd" = 1 ] && [ ! -e "$UNITS/$s.service" ]; then fresh="$fresh $s"; fi
    done
    if put "$src/wwg" "$BIN/wwg" 755; then changed=$list; fi
    if [ "$systemd" = 1 ]; then
        for s in $list; do
            if put "$src/systemd/$s.service" "$UNITS/$s.service" 644; then changed="$changed $s"; fi
        done
        systemctl daemon-reload
    fi
    now=$(version_of "$BIN/wwg")
    if [ -z "$changed" ]; then
        say "没有改动，本机已经是 $now"
    elif [ -z "$before" ] || [ "$before" = "$now" ]; then
        say "已放好 WWG $now"
    else
        say "已更新 WWG：$before → $now"
    fi
    if [ -z "$before" ]; then say "以后升级用 sudo wwg upgrade，卸载用 sudo wwg uninstall"; fi
    if [ "$systemd" = 0 ]; then
        warn "本机没有运行 systemd，服务要自己安排启动：成员 wwg up，控制器 wwg ctl up，中继 wwg relay up"
        if [ $# = 0 ]; then return; fi
        sub=${role#wwg}
        sub=${sub#-}
        die "程序已装好，设置还没有做：先启动服务（ctl init 不用先启动），再运行 wwg ${sub:+$sub }$1"
    fi
    if [ $start = 0 ]; then return; fi

    for s in $active; do
        stale "$s" || continue
        systemctl restart "$s" 2> /dev/null || :
        healthy "$s" || restore "$s"
        say "$s 已重新启动"
    done
    for s in $fresh; do systemctl enable --quiet "$s" 2> /dev/null || :; done
    failed=0
    for s in $fresh $again; do
        # 还没有建立网络的控制器，建好以后才启动。
        if [ "$s" = wwg-ctl ] && [ ! -e /var/lib/wwg-ctl/site.json ]; then continue; fi
        systemctl start "$s" 2> /dev/null || :
        if healthy "$s"; then
            say "$s 已启动，开机自动运行"
        else
            say "$s 没有启动成功，原因见：journalctl -u $s -n 50"
            failed=1
        fi
    done
    if has "$fresh" wwg && [ ! -c /dev/net/tun ] && ! modprobe tun 2> /dev/null; then
        warn "没有 /dev/net/tun，建立不了虚拟网卡。在容器里运行时，请在宿主机上放行它"
    fi
    [ $failed = 0 ] || exit 1
    # 早先的版本，每个角色一个程序。
    rm -f "${BIN:?}/wwg-ctl" "${BIN:?}/wwg-relay"
    if [ $# -gt 0 ]; then begin "$@"; else hint; fi
}

# 运行写在后面的设置命令。
begin() {
    say ""
    if [ "$1" != init ]; then
        # 脚本是经管道来的时候，标准输入是脚本自己，加入码改从终端读。
        # 不能用 exec 换掉整个 sh 的标准输入：它会接着把终端当成脚本来读，做完了也不结束。
        if [ ! -f "$0" ] && [ ! -t 0 ] && ! has "$*" - && terminal; then
            tell "$role" "$@" < /dev/tty
        else
            tell "$role" "$@"
        fi
        if [ "$1" = listen ]; then firewall; fi
        return
    fi
    made=$(tell "$role" "$@")
    # 最后一句讲的是怎样启动，这里马上就做。
    say "$made" | sed '/^接下来/d'
    firewall
    systemctl start wwg-ctl 2> /dev/null || :
    healthy wwg-ctl || die "wwg-ctl 没有启动成功，原因见：journalctl -u wwg-ctl -n 50"
    say ""
    say "wwg-ctl 已启动，开机自动运行。用这张加入码接入设备："
    tell wwg-ctl code
    say ""
    tell wwg-ctl web
}

# 本机开着防火墙时，说明怎样放行上面列出的端口。
firewall() {
    if have ufw && LC_ALL=C ufw status 2> /dev/null | grep -q '^Status: active'; then
        say "本机开着 ufw。上面列出的端口逐个这样放行：sudo ufw allow 端口/udp，TCP 端口写 端口/tcp"
    elif have firewall-cmd && firewall-cmd --state > /dev/null 2>&1; then
        say "本机开着 firewalld。上面列出的端口逐个这样放行：sudo firewall-cmd --permanent --add-port=端口/udp，TCP 端口写 端口/tcp，最后 sudo firewall-cmd --reload"
    fi
}

# 接下来要做什么。只对新装的说。
hint() {
    # 有的系统，sudo 不在 /usr/local/bin 里找程序。
    at=''
    if grep -qsE '^[^#]*secure_path' /etc/sudoers && ! grep -sE '^[^#]*secure_path' /etc/sudoers | grep -q "$BIN"; then at=$BIN/; fi
    for s in $fresh; do
        say ""
        case $s in
            wwg)
                say "加入控制器管理的网络（按提示粘贴加入码）："
                say "  sudo ${at}wwg join --name 设备名"
                say "或者两台设备直连，不要控制器：一台运行第一条，另一台运行第二条，粘贴第一台给出的加入码"
                say "  sudo ${at}wwg listen"
                say "  sudo ${at}wwg connect"
                ;;
            wwg-relay)
                say "加入网络（按提示粘贴加入码），然后在控制器上批准它当中继："
                say "  sudo ${at}wwg relay join --name 设备名"
                say "  sudo ${at}wwg ctl relay approve 设备名"
                ;;
            wwg-ctl)
                if [ -e /var/lib/wwg-ctl/site.json ]; then continue; fi
                say "建立网络，再取得加入码："
                say "  sudo ${at}wwg ctl init --host 本机的域名或公网地址"
                say "  sudo systemctl start wwg-ctl"
                say "  sudo ${at}wwg ctl code"
                ;;
        esac
    done
}

terminal() { (exec < /dev/tty) 2> /dev/null; }
# 在终端里问一句：$1 问题，$2 直接回车时的回答。回答放进变量 answer
ask() {
    printf '%s%s：' "$1" "${2:+（直接回车为 $2）}"
    read -r answer < /dev/tty || answer=''
    answer=${answer:-$2}
}
# 第一次安装，什么参数也没有：问清楚用途再装。
choose() {
    say "这台机器用来做什么？"
    say "  1  成员设备，加入控制器管理的网络"
    say "  2  控制器，管理一张网络。要有公网地址，或者路由器能映射端口"
    say "  3  两台设备直连，等对方连进来"
    say "  4  两台设备直连，连到正在等的那台"
    say "  5  独立中继，替连不通的设备转发。要有公网地址"
    say "  6  先只装程序"
    ask "请输入数字" 1
    role=wwg
    case $answer in
        1) set -- join ;;
        2)
            role=wwg-ctl
            ask "成员用什么域名或公网地址找到这台机器" ""
            [ -n "$answer" ] || die "控制器要有域名或公网地址，没有安装"
            set -- init --host "$answer"
            ask "另外在哪个 TCP 端口伪装成 HTTPS，让受限的网络也能连上。写 0 不开" 443
            if [ "$answer" != 0 ]; then set -- "$@" --tls "$answer"; fi
            ;;
        3)
            ask "对方用什么域名或地址找到这台机器。不写时自动查找" ""
            if [ -n "$answer" ]; then set -- listen --host "$answer"; else set -- listen; fi
            ;;
        4) set -- connect ;;
        5) role=wwg-relay && set -- join ;;
        6) set -- ;;
        *) die "没有这一项：$answer" ;;
    esac
    list=$role
    setup "$@"
}

remove() {
    # 断开的可能正是运行这个脚本的登录，也要做完。
    trap '' HUP PIPE
    kept=''
    for s in $list; do
        unit=$UNITS/$s.service
        if [ "$systemd" = 1 ] && [ ! -e "$unit" ]; then
            # 早先卸载过、资料还留着的，这时可以接着删除资料。
            if [ $purge = 0 ] || [ ! -e "/var/lib/$s" ]; then
                say "$s 没有安装"
                continue
            fi
        fi
        if [ $purge = 1 ] && [ "$s" != wwg-ctl ] && running "$s"; then
            sub=${s#wwg}
            timeout 10 "$BIN/wwg" ${sub:+"${sub#-}"} leave > /dev/null 2>&1 || :
        fi
        if [ -e "$unit" ] && [ "$systemd" = 1 ]; then
            # 停止时程序会还原路由、防火墙规则和 DNS。
            systemctl disable --quiet --now "$s" || :
            rm -f "$unit"
            systemctl daemon-reload
            systemctl reset-failed "$s" 2> /dev/null || :
        fi
        # 之前崩溃过的话，可能还留着。
        if [ "$s" = wwg ] && [ -x "$BIN/wwg" ]; then "$BIN/wwg" clean > /dev/null 2>&1 || :; fi
        # 从来没有加入过网络的，目录是空的。
        rmdir "/var/lib/${s:?}" 2> /dev/null || :
        if [ ! -e "/var/lib/$s" ]; then
            say "$s 已卸载"
        elif [ $purge = 1 ] && [ "$s" != wwg-ctl ]; then
            # 以动态用户运行的服务，/var/lib 下是指向 /var/lib/private 的链接。
            rm -rf "/var/lib/${s:?}" "/var/lib/private/${s:?}" "${UNITS:?}/${s:?}.service.d"
            say "$s 已卸载，身份和设置已删除"
        else
            say "$s 已卸载，身份和设置还在 /var/lib/$s"
            # 程序删掉以后，就不能再用 --purge 了。控制器的私钥另外说明，不在这里给出删除的命令。
            if [ "$s" = wwg ]; then kept="$kept /var/lib/wwg"; fi
            if [ "$s" = wwg-relay ]; then kept="$kept /var/lib/wwg-relay /var/lib/private/wwg-relay"; fi
        fi
        if [ $purge = 1 ] && [ "$s" = wwg-ctl ] && [ -e /var/lib/wwg-ctl ]; then
            say "  里面是整个网络的签名私钥，删除后所有成员都要重新加入，所以没有自动删除。"
            say "  确实不要了，请自己删除 /var/lib/wwg-ctl 和 /var/lib/private/wwg-ctl"
        fi
    done
    if [ -n "$kept" ]; then
        say "以后重新安装会接着用。确实不要了，请自己删除：sudo rm -rf$kept"
    fi
    # 别的角色还在用时，程序留着。
    if [ -z "$(installed)" ]; then rm -f "${BIN:?}/wwg"; fi
}

# 本机已经装了哪些服务。
installed() { for s in $ALL; do if [ -e "$UNITS/$s.service" ]; then printf ' %s' "$s"; fi; done; }

main() {
    from='' version='' start=1 upgrade=0 check=0 uninstall=0 purge=0 role='' list=''
    while [ $# -gt 0 ]; do
        case $1 in
            --from | --version)
                [ $# -ge 2 ] || die "$1 后面缺少值"
                if [ "$1" = --from ]; then from=${2%/}; else version=$2; fi
                shift
                ;;
            --no-start) start=0 ;;
            --upgrade) upgrade=1 ;;
            --check) upgrade=1 check=1 ;;
            --uninstall) uninstall=1 ;;
            --purge) uninstall=1 purge=1 ;;
            -h | --help)
                usage
                return
                ;;
            -*) die "不认识的选项：$1。选项要写在最前面，用法见 install.sh --help" ;;
            *) break ;;
        esac
        shift
    done
    while [ $# -gt 0 ]; do
        case $1 in
            member | wwg) role=wwg ;;
            ctl | wwg-ctl) role=wwg-ctl ;;
            relay | wwg-relay) role=wwg-relay ;;
            *) break ;;
        esac
        list="$list $role"
        shift
    done
    if [ $# -gt 0 ]; then
        case ${role:=wwg}/$1 in
            wwg/join | wwg/listen | wwg/connect | wwg-ctl/init | wwg-relay/join) list=${list:-$role} ;;
            *) die "不认识的参数：$1。用法见 install.sh --help" ;;
        esac
        if [ $upgrade = 1 ] || [ $uninstall = 1 ] || [ $start = 0 ]; then die "这个选项不能和 $1 一起用"; fi
    fi

    [ "$(uname -s)" = Linux ] || die "这个脚本只用于 Linux"
    case $(uname -m) in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "还不支持这种处理器：$(uname -m)" ;;
    esac
    [ "$(id -u)" = 0 ] || [ $check = 1 ] || die "需要管理员权限，请用 sudo 运行"
    systemd=0
    if [ -d /run/systemd/system ]; then systemd=1; fi

    old=$(installed)
    if [ $uninstall = 1 ]; then
        if [ -z "$list" ]; then
            list=$old
            # 没有 systemd 时看不出装过哪些，按留下的资料算。要删除资料时，早先卸载过的也算上。
            if [ -z "$old" ] || [ $purge = 1 ]; then
                for s in $ALL; do if [ -e "/var/lib/$s" ] && ! has "$list" "$s"; then list="$list $s"; fi; done
            fi
            if [ -z "$old" ] && [ ! -e "$BIN/wwg" ] && { [ $purge = 0 ] || [ -z "$list" ]; }; then die "本机没有安装 WWG"; fi
            list=${list:-wwg}
        fi
        remove
    elif [ $upgrade = 0 ] && [ $# = 0 ] && [ $start = 1 ] && [ -z "$list$old" ] && [ ! -e "$BIN/wwg" ] && [ -t 1 ] && terminal; then
        choose
    else
        # 程序只有一个，换了以后，本机已有的服务也要一起换。
        for s in $old; do has "$list" "$s" || list="$list $s"; done
        list=${list:-wwg}
        setup "$@"
    fi
}

main "$@"
