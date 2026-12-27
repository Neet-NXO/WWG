#!/bin/bash
# 在一个用完就删的容器里运行 test_install.py，里面有真的 systemd。要 Docker 和管理员权限。
#
#     dist/build.sh
#     sudo tests/install/container.sh debian:13
#
# 不要同时跑两个：没有 cgroup v2 的机器上，几个容器共用一个控制组目录，会互相干扰。
set -euo pipefail
cd "$(dirname "$0")/../.."
image=$1
tag=wwg-install-test:${image//[:\/]/-}
name=wwg-install-test

docker build -q -t "$tag" - > /dev/null << EOF
FROM $image
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \\
    systemd systemd-sysv dbus iproute2 iputils-ping iptables procps curl openssl ca-certificates python3
CMD ["/sbin/init"]
EOF

own='' share=()
finish() {
    docker rm -f "$name" > /dev/null 2>&1 || :
    if [ -n "$own" ]; then
        # 里面的 systemd 留下的空目录。
        find "$own"/*.slice "$own"/*.scope -depth -type d -exec rmdir {} + 2> /dev/null || :
        umount "$own" && rmdir "$own"
    fi
}
trap finish EXIT
if [ "$(stat -fc %T /sys/fs/cgroup)" != cgroup2fs ]; then
    # 本机还在用旧的控制组：另外挂一份 v2 给容器里的 systemd。
    own=$(mktemp -d)
    mount -t cgroup2 none "$own"
    share=(-v "$own:/sys/fs/cgroup:rw")
fi

docker rm -f "$name" > /dev/null 2>&1 || :
docker run -d --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    "${share[@]}" -v "$PWD:/src:ro" -e container=docker "$tag" > /dev/null
for _ in {1..50}; do
    if docker exec "$name" systemctl is-system-running 2> /dev/null | grep -qx 'running\|degraded'; then break; fi
    sleep 0.2
done
echo "== $image"
docker exec -e PYTHONDONTWRITEBYTECODE=1 "$name" python3 /src/tests/install/test_install.py
