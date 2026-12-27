#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
lab=tests/interop/host-and-network-trouble
bin=${BIN:-target/release}
id=trouble-$(cat /proc/sys/kernel/random/uuid)
tmp=$(mktemp -d)
cleanup() {
    if [[ -n ${worker:-} ]]; then kill "$worker" 2>/dev/null || :; fi
    docker logs --tail 20 "$id-d" >&2 2>/dev/null || :
    docker rm -f "$id-d" "$id-c" >/dev/null 2>&1 || :
    docker network rm "$id" >/dev/null 2>&1 || :
    docker volume rm "$id" >/dev/null 2>&1 || :
    rm -rf "$tmp"
}
trap cleanup EXIT
chmod 711 "$tmp"
cc -O2 -shared -fPIC -Wall -Werror "$lab"/*.c -o "$tmp/fault.so"
protoc -Iproto --python_out="$tmp" --grpc_out="$tmp" \
    --plugin=protoc-gen-grpc="$(command -v grpc_python_plugin)" proto/rustbgpd.proto
image=$(docker build -q - < "$lab/Dockerfile")
lane=${LANE:-$((1 + RANDOM % 250))}
[[ $lane =~ ^[1-9][0-9]{0,2}$ && $lane -lt 255 ]] || exit 2
net=10.74.$lane.
docker network create --internal --subnet "${net}0/24" --gateway "${net}254" "$id" >/dev/null
docker volume create "$id" >/dev/null
common=(--network "$id" --init --cap-add NET_ADMIN -e LAN4="$net" -v "$id:/run/lab"
    -v "$PWD/tests:/tests:ro" -v "$tmp:/generated:ro" -e TOKIO_WORKER_THREADS=2)
# Only numeric limits for this container cross the boundary. No Docker socket in the lab.
mkfifo "$tmp/request" "$tmp/reply"
limits() {
    while read -r -a flags < "$tmp/request"; do
        for flag in "${flags[@]}"; do
            [[ $flag =~ ^--(cpus|memory|memory-swap|pids-limit)=[0-9.]+$ ]] || exit 2
        done
        if docker update "${flags[@]}" "$id-d" >/dev/null; then echo ok; else echo failed; fi > "$tmp/reply"
    done
}
limits & worker=$!
docker run -d --name "$id-d" "${common[@]}" --ip "${net}1" --cap-add SYS_RESOURCE \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 --cpus=2 --memory=512m --memory-swap=512m \
    --pids-limit=256 --tmpfs /state:size=8m,mode=0700,uid=65534,gid=65534 \
    -v "$(realpath -e "$bin/rustbgpd"):/usr/local/bin/rustbgpd:ro" \
    -v "$(realpath -e "$bin/rbgp"):/usr/local/bin/rbgp:ro" \
    "$image" python3 -u supervisor.py >/dev/null
docker run --name "$id-c" "${common[@]}" --ip "${net}2" \
    "$image" \
    bash -ec 'for i in {11..14}; do ip addr add "$LAN4$i/32" dev eth0; done
        exec python3 -u run.py "$@"' -- "$@"
