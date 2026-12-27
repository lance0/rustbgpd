#!/usr/bin/env bash
# Sourced by the package driver. The DUT distributes routes, never packets.

peers_config() {
    : "${base:?missing bridge prefix}"
    local i
    for i in 3 4; do
        cat <<EOF
[[neighbors]]
address = "$base.$i"
remote_asn = 6500$i
families = ["ipv4_unicast"]
route_server_client = true
graceful_restart = true
EOF
    done
}

peers_start() {
    : "${out:?}" "${net:?}" "${name:?}" "${base:?}"
    cat >"$out/peers-frr.conf" <<EOF
log stdout informational
ip prefix-list FROM-RS permit 198.51.100.4/32
ip prefix-list TO-RS permit 192.0.2.3/32
router bgp 65003
 bgp router-id $base.3
 bgp graceful-restart
 neighbor $base.2 remote-as 65000
 no neighbor $base.2 enforce-first-as
 neighbor $base.2 timers connect 2
 address-family ipv4 unicast
  network 192.0.2.3/32
  neighbor $base.2 prefix-list FROM-RS in
  neighbor $base.2 prefix-list TO-RS out
 exit-address-family
EOF
    cat >"$out/peers-bird.conf" <<EOF
log stderr all;
router id $base.4;
protocol device {}
protocol static {
  ipv4;
  route 198.51.100.4/32 blackhole;
}
protocol kernel {
  ipv4 { export where source = RTS_BGP; };
}
protocol bgp route_server {
  local $base.4 as 65004;
  neighbor $base.2 as 65000;
  graceful restart on;
  connect retry time 2;
  ipv4 {
    import where net = 192.0.2.3/32;
    export where source = RTS_STATIC;
  };
}
EOF
    # Sink unrouted probes locally: a withdrawal must neither stop ping with
    # ENETUNREACH nor leak test traffic through Docker's default gateway.
    docker run -d --name "$name-frr" --network "$net" --ip "$base.3" --cap-add NET_ADMIN \
        --cap-add SYS_ADMIN -v "$out/peers-frr.conf:/etc/frr/frr.conf:ro" quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2 sh -ec '
        ip addr add 192.0.2.3/32 dev lo
        ip link add sink type dummy
        ip link set sink up
        ip route replace default dev sink
        touch /etc/frr/vtysh.conf
        sed -i "s/^bgpd=no/bgpd=yes/" /etc/frr/daemons
        exec /usr/lib/frr/docker-start' >/dev/null || return 1
    docker run -d --name "$name-bird" --network "$net" --ip "$base.4" --cap-add NET_ADMIN \
        -v "$out/peers-bird.conf:/bird.conf:ro" bird:v2.20.1-m104 sh -ec '
        ip addr add 198.51.100.4/32 dev lo
        ip route del default
        exec bird -f -c /bird.conf' >/dev/null
}

# Only the continuous probe sends echo requests in this network namespace.
_peers_counts() {
    docker exec "$name-frr" awk '
        /^Icmp: InMsgs/ { for (i=2; i<=NF; i++) col[$i]=i; next }
        /^Icmp:/ { print $col["OutEchos"], $col["InEchoReps"]; exit }
    ' /proc/net/snmp
}

peers_mark() {
    local sent received
    read -r sent received < <(_peers_counts) || return 1
    printf '%s %s sent=%d received=%d lost=%d\n' "$(date -u +%FT%T.%3NZ)" "$1" \
        "$sent" "$received" "$((sent - received))" | tee -a "$out/peers.log"
}

peers_ready() {
    local deadline=$((SECONDS + 90)) before sent received
    while (( SECONDS < deadline )); do
        # Retained GR routes can answer ping even if the new DUT never started.
        if docker exec "$name-bird" birdc show protocols route_server | grep -q Established &&
            docker exec "$name-frr" vtysh -c "show bgp neighbors $base.2" | grep 'BGP state = Established' >/dev/null &&
            docker exec "$name-frr" ip route get 198.51.100.4 | grep -Fq "via $base.4 " &&
            docker exec "$name-bird" ip route get 192.0.2.3 | grep -Fq "via $base.3 "; then
            if ! docker exec "$name-frr" test -f /tmp/ping.pid; then
                docker exec -d "$name-frr" sh -ec '
                    echo $$ >/tmp/ping.pid
                    exec ping -i 0.2 -I 192.0.2.3 198.51.100.4 >/tmp/ping.log 2>&1' || return 1
            fi
            read -r sent before < <(_peers_counts) || return 1
            sleep 0.4
            read -r sent received < <(_peers_counts) || return 1
            if (( received > before )); then
                docker exec "$name-frr" vtysh -c "show bgp neighbors $base.2" >>"$out/peers-frr.txt"
                docker exec "$name-bird" birdc show protocols all route_server >>"$out/peers-bird.txt"
                peers_mark ready
                return
            fi
        fi
        sleep 1
    done
    echo 'Timed out waiting for both BGP sessions and routed ICMP replies' >&2
    return 1
}

peers_stop() {
    local peer rc=0
    if docker exec "$name-frr" test -f /tmp/ping.pid 2>/dev/null; then
        docker exec "$name-frr" timeout 3 sh -ec '
            pid=$(cat /tmp/ping.pid)
            kill -INT "$pid"
            while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
            cat /tmp/ping.log' >"$out/peers-ping.log" || rc=1
        peers_mark total || rc=1
    fi
    for peer in frr bird; do
        docker logs --timestamps "$name-$peer" >"$out/peers-$peer.log" 2>&1 || :
        docker rm -f "$name-$peer" >/dev/null 2>&1 || :
    done
    return "$rc"
}
