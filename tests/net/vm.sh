#!/bin/bash
# 本机内核没有 IPv6 时，在带 IPv6 的虚拟机里跑多机检查。需要 root、Ubuntu 24.04；不需要 KVM。
#
#   tests/net/vm.sh setup                 只做一次：装 qemu，下载 Ubuntu 的内核，做好 initrd（约 100 MB）
#   tests/net/vm.sh run '命令'            开机、运行、关机，打印命令的输出，返回它的退出码
#
# 虚拟机没有自己的系统镜像：它把本机的 / 以只读方式挂进去，上面盖一层内存盘，所以本机装的
# python3、iproute2、nftables、编译好的程序都直接能用，写入的东西关机就没有了，不会改到本机。
# 唯一能带出来的是 $VM_DIR/out（在虚拟机里是 /out）。虚拟机没有网卡，访问不了外网。
#
# 环境变量：VM_DIR 工作目录（默认 /var/tmp/wwg-ipv6-vm，不要放在 /tmp 或 /run 里，虚拟机里这两处是空的），
#           T 时限秒数（默认 1500），C 处理器个数（默认 4），MEM 内存 MB（默认 4096），K 内核版本。
set -euo pipefail
W=${VM_DIR:-/var/tmp/wwg-ipv6-vm}
mkdir -p "$W"; cd "$W"

setup() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q >/dev/null
    apt-get install -qy --no-install-recommends qemu-system-x86 zstd kmod cpio >/dev/null
    K=${K:-$(apt-cache depends linux-image-virtual | sed -n 's/.*Depends: linux-image-\([0-9].*\)/\1/p' | head -1)}
    echo "内核 $K"
    rm -rf deb root ir; mkdir -p deb root ir/{bin,m,p,n,dev,proc,sys} out; chmod 777 deb
    (cd deb && apt-get download "linux-image-$K" "linux-modules-$K" busybox-static >/dev/null)
    for d in deb/*.deb; do dpkg-deb -x "$d" root; done
    # 有的包放在 /lib 下，有的在 /usr/lib 下，合到一处。
    [ -d root/lib/modules ] || { mkdir -p root/lib; mv root/usr/lib/modules root/lib/; }
    depmod -b "$W/root" "$K"
    cp "$(find root -name busybox -type f | head -1)" ir/bin/busybox
    for m in fs/netfs/netfs net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/overlayfs/overlay; do
        zstd -dqf "root/lib/modules/$K/kernel/$m.ko.zst" -o "ir/m/${m##*/}.ko"
    done
    cat > ir/init <<'E'
#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc; $B mount -t sysfs s /sys; $B mount -t devtmpfs d /dev
for m in netfs 9pnet 9pnet_virtio 9p overlay; do $B insmod /m/$m.ko || $B echo "insmod $m"; done
$B mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose,ro host /p || $B echo nohost
$B mount -t tmpfs -o size=1500m t /n; $B mkdir -p /n/u /n/w /nr
$B mount -t overlay -o lowerdir=/p,upperdir=/n/u,workdir=/n/w o /nr || $B echo nooverlay
R=/nr
$B cp $B $R/usr/bin/busybox.vm
$B mount -t proc proc $R/proc; $B mount -t sysfs s $R/sys; $B mount -t devtmpfs d $R/dev; $B mkdir -p $R/dev/pts $R/dev/shm; $B mount -t devpts x $R/dev/pts; $B mount -t tmpfs x $R/dev/shm
$B mount -t tmpfs x $R/run; $B mount -t tmpfs x $R/tmp
$B mkdir -p $R/out; $B mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000 out $R/out
$B mount -t cgroup2 c $R/sys/fs/cgroup
exec $B switch_root $R /bin/bash /out/init2
E
    chmod 755 ir/init
    (cd ir && find . | cpio -o -H newc 2>/dev/null | gzip -1 > ../initrd.gz)
    echo "$K" > kernel
    echo "准备好了，试一下开机："
    run 'uname -r; ls /proc/sys/net; modprobe veth && modprobe nf_tables && echo 模块可用'
}

run() {
    K=$(cat kernel)
    cat > out/init2 <<E
export PATH=$PATH HOME=/root LANG=C.UTF-8
ln -sf /proc/self/fd /dev/fd; ln -sf /proc/self/fd/0 /dev/stdin; ln -sf /proc/self/fd/1 /dev/stdout; ln -sf /proc/self/fd/2 /dev/stderr
mkdir -p /usr/lib/modules; ln -sfn $W/root/lib/modules/$K /usr/lib/modules/$K
ip link set lo up
/bin/bash /out/run.sh > /out/log 2>&1
echo \$? > /out/code
sync; /usr/bin/busybox.vm poweroff -f
E
    printf '%s\n' "cd /" "$*" > out/run.sh
    : > out/log; echo 255 > out/code
    timeout "${T:-1500}" qemu-system-x86_64 -machine q35 -accel tcg,thread=multi,tb-size=1024 -cpu max -smp "${C:-4}" -m "${MEM:-4096}" \
        -nographic -no-reboot -net none \
        -kernel "root/boot/vmlinuz-$K" -initrd initrd.gz -append "console=ttyS0 quiet panic=-1 mitigations=off tsc=reliable" \
        -virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap \
        -virtfs local,path="$W/out",mount_tag=out,security_model=none </dev/null > console 2>&1 || echo "虚拟机没有正常关机（超时？），见 $W/console" >&2
    cat out/log
    return "$(cat out/code)"
}

case ${1:-} in
    setup) setup ;;
    run) shift; run "$@" ;;
    *) sed -n '2,14s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
