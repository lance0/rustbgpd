#!/usr/bin/env bash
# Run with local Linux rustbgpd and rbgp binaries in BIN_DIR. Two independent
# OSPF links to a border router; iBGP uses a third link that stays up.
set -euo pipefail
cd "$(dirname "$0")/../../.."
bin=$(realpath "${BIN_DIR:-target/debug}")
out=${ARTIFACT_DIR:-$(mktemp -d)}
mkdir -p "$out"
out=$(realpath "$out")
name=fib-igp-$$-$RANDOM
frr=${FRR_IMAGE:-quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2}
runtime=${RB_IMAGE:-debian:trixie-slim}
for exe in rustbgpd rbgp; do test -x "$bin/$exe"; done
run() { timeout 20 docker exec "$name" "$@"; }
cleanup() {
    timeout 5 docker logs "$name-rb" >"$out/rustbgpd.log" 2>&1 || :
    run vtysh -c 'show ip ospf neighbor' >"$out/neighbors" || :
    run vtysh -N border -c 'show bgp summary' >"$out/bgp" || :
    timeout 20 docker rm -f "$name-rb" "$name" >/dev/null 2>&1 || :
}
trap cleanup EXIT
trap 'exit 1' TERM INT
printf 'Evidence: %s\n' "$out"
timeout 30 docker run -d --pull never --name "$name" --network none --privileged --memory 2g \
    --entrypoint sleep "$frr" infinity >/dev/null
# All interfaces and namespaces, including the border, live inside this container.
timeout 30 docker exec -i "$name" sh -es <<'NET'
ip netns add border
ip -n border link set lo up
ip -n border addr add 198.18.0.2/32 dev lo
for n in 1 2 99; do
    ip link add edge$n type veth peer name peer$n netns border
    ip addr add 10.99.$n.1/30 dev edge$n
    ip link set edge$n up
    ip -n border addr add 10.99.$n.2/30 dev peer$n
    ip -n border link set peer$n up
done
mkdir -p /run/frr/border /etc/frr/border
touch /etc/frr/vtysh.conf /etc/frr/border/vtysh.conf /etc/frr/frr.conf /etc/frr/border/frr.conf
chown -R frr:frr /run/frr
for side in edge peer; do
    {
        for n in 1 2; do
            echo "interface $side$n"
            echo ' ip ospf network point-to-point'
            echo " ip ospf cost $((10 * n))"
            echo ' ip ospf area 0'
            echo 'exit'
        done
        if [ "$side" = peer ]; then
            echo 'interface lo'
            echo ' ip ospf area 0'
            echo 'exit'
        fi
        echo 'router ospf'
        if [ "$side" = peer ]; then
            echo ' ospf router-id 198.18.0.2'
        else
            echo ' ospf router-id 10.99.99.1'
        fi
    } >"/tmp/$side.conf"
done
/usr/lib/frr/zebra -d -f /dev/null
/usr/lib/frr/ospfd -d -f /tmp/edge.conf
ip netns exec border /usr/lib/frr/zebra -N border -d -f /dev/null
ip netns exec border /usr/lib/frr/ospfd -N border -d -f /tmp/peer.conf
cat >/tmp/bgp.conf <<'BGP'
route-map SET-HOP permit 10
 set ip next-hop 198.18.0.2
exit
router bgp 65001
 bgp router-id 198.18.0.2
 no bgp network import-check
 neighbor 10.99.99.1 remote-as 65001
 neighbor 10.99.99.1 timers connect 1
 address-family ipv4 unicast
  neighbor 10.99.99.1 route-map SET-HOP out
BGP
awk 'BEGIN {for(i=0;i<10000;i++)printf "  network 10.100.%d.%d/32\n",int(i/256),i%256}' >>/tmp/bgp.conf
ip netns exec border /usr/lib/frr/bgpd -N border -d -f /tmp/bgp.conf
NET

timeout 30 docker run -d --pull never --name "$name-rb" --network "container:$name" --cap-add NET_ADMIN --memory 2g \
    -v "$bin/rustbgpd:/usr/local/bin/rustbgpd:ro" -v "$bin/rbgp:/usr/local/bin/rbgp:ro" \
    -v "$PWD/tests/fixtures/grpc-test-only-operator.token:/token:ro" \
    -v "$PWD/tests/interop/configs/rustbgpd-fib-recursive-next-hops.toml:/config.toml:ro" \
    --entrypoint sh "$runtime" -ec 'mkdir -p /run/rustbgpd; install -m 600 /token /run/rustbgpd/grpc-test-only-operator.token; exec rustbgpd /config.toml' >/dev/null

now_ms() { python3 -c 'import time; print(time.monotonic_ns() // 1000000)'; }
check() {
    local tag=$1 gw=$2 deadline=$((SECONDS+$3)) started
    until run ip -4 route show 198.18.0.2/32 | grep -F "via $gw " | grep -q 'proto ospf'; do
        (( SECONDS < deadline )) || { run ip route; return 1; }
        sleep .1
    done
    started=$(now_ms)
    # ip omits /32 for host routes. Check the complete prefix set, not a count
    # of lines containing the gateway or a sample from the start of the table.
    until run ip -4 route show table 2000 >"$out/$tag.routes" && awk -v gw="$gw" '
        $2=="via" && $3==gw && /proto (bgp|186) / && /metric 200( |$)/ {sub(/\/32$/, "", $1); seen[$1]++}
        END {if (NR != 10000) exit 1; for (i=0;i<10000;i++) if (seen[sprintf("10.100.%d.%d",int(i/256),i%256)] != 1) exit 1}
    ' "$out/$tag.routes"; do
        (( SECONDS < deadline )) || { timeout 5 docker logs --tail 20 "$name-rb"; return 1; }
        sleep .1
    done
    echo "$tag: 10000 routes via $gw, $(($(now_ms)-started)) ms since observing OSPF route"
    timeout 15 docker exec "$name-rb" rbgp -s http://127.0.0.1:50051 --token-file /run/rustbgpd/grpc-test-only-operator.token \
        rib fib --table edge --limit 1 --json >"$out/$tag.json"
    jq -e --arg gateway "$gw" '.total_count == 10000 and .routes[0].state == "installed" and .routes[0].next_hops == [$gateway]' "$out/$tag.json"
}
check initial 10.99.1.2 90
run vtysh -c 'configure terminal' -c 'interface edge1' -c 'ip ospf cost 100'
check moved 10.99.2.2 20
