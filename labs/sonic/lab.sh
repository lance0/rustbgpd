#!/usr/bin/env bash
# lab: sonic  slug: sonic-sidecar
# summary: Run rustbgpd beside FRR on a SONiC virtual switch and follow an RTBH route to APPL_DB.
#
set -euo pipefail

if [[ $# != 1 ]]; then
    echo 'usage: lab.sh up|verify|break|explain|down' >&2
    exit 2
fi
case "$1" in
    up|verify|break|explain|down) ;;
    *) echo "unknown sonic phase: $1" >&2; exit 2 ;;
esac

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
lab="$repo_root/labs/sonic"
image=${RUSTBGPD_IMAGE:-ghcr.io/lance0/rustbgpd:0.88.0}
compose=(docker compose --project-name rustbgpd-lab-sonic --file "$lab/docker-compose.yml")

# Run a command on the switch. The login is the public default of the VS image.
switch() {
    "${compose[@]}" exec -T sonic sshpass -p YourPaSsWoRd ssh -q -p 2222 \
        -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        admin@127.0.0.1 "$@"
}

rb() {
    switch docker exec rustbgpd rbgp "$@" </dev/null
}

bgpd_ready() {
    switch "docker exec bgp vtysh -c 'show running-config' | grep -q '^router bgp 65100'" </dev/null
}

established() {
    rb --json neighbor | python3 -c '
import json, sys
sys.exit(not any(p.get("address") == "10.1.0.1" and p.get("state") == "Established"
    for p in json.load(sys.stdin)))
'
}

discarded() {
    [[ $(switch sonic-db-cli APPL_DB hget ROUTE_TABLE:203.0.113.7 blackhole </dev/null) == true ]]
}

verify() {
    established && discarded
}

wait_for() {
    local attempt
    for ((attempt = 0; attempt < 150; attempt++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    echo "Timed out waiting for $*. Run 'just lab sonic explain' or 'just lab sonic down'." >&2
    return 1
}

case "$1" in
    up)
        if [[ ! -f ${SONIC_VS_IMAGE:-} ]]; then
            echo 'Set SONIC_VS_IMAGE to a sonic-vs.img.gz file; see docs/cookbook/sonic-sidecar.md.' >&2
            exit 1
        fi
        SONIC_VS_IMAGE=$(realpath -- "$SONIC_VS_IMAGE")
        export SONIC_VS_IMAGE
        "${compose[@]}" up -d --build --no-recreate
        wait_for bgpd_ready
        if ! switch docker image inspect "$image" </dev/null >/dev/null 2>&1; then
            docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
            docker save "$image" | switch docker load
        fi
        tar -cC "$lab" rustbgpd.toml switch.json -C "$repo_root/examples/systemd" \
            rustbgpd-container.service | switch tar -xmC /tmp
        switch bash -s -- "$image" <<'SWITCH'
set -euo pipefail
sudo install -d -o 999 -g 999 -m 0755 /etc/rustbgpd
sudo install -d -o 999 -g 999 -m 0700 /var/lib/rustbgpd
sudo install -o 999 -g 999 -m 0600 /tmp/rustbgpd.toml /etc/rustbgpd/config.toml
sudo install -m 0644 /tmp/rustbgpd-container.service /etc/systemd/system/
echo "RUSTBGPD_IMAGE=$1" | sudo tee /etc/default/rustbgpd-container >/dev/null
# Services that start late in the boot write to CONFIG_DB as well, and the
# patch tool then reports a mismatch. It must not read this script from stdin.
tries=0
until sudo config apply-patch /tmp/switch.json </dev/null; do
    ((++tries < 6))
    sleep 20
done
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd-container
SWITCH
        wait_for established
        rb rib add 203.0.113.7/32 --next-hop 192.0.2.1 --communities BLACKHOLE,NO_EXPORT
        wait_for verify
        echo 'Ready: the session is Established and APPL_DB holds a blackhole route for 203.0.113.7.'
        ;;
    verify)
        if ! verify; then
            echo 'Verification failed: expected an Established session and a blackhole route in APPL_DB.' >&2
            exit 1
        fi
        ;;
    break)
        switch 'echo "[{\"op\": \"remove\", \"path\": \"/STATIC_ROUTE\"}]" > /tmp/remove.json
            sudo config apply-patch /tmp/remove.json' </dev/null
        echo 'Removed the discard route that the RTBH next hop resolves to.'
        echo 'Follow 203.0.113.7/32 with: just lab sonic explain'
        ;;
    explain)
        rb neighbor
        rb rib advertised 10.1.0.1
        switch bash -s <<'SWITCH'
echo 'bgpd:'; docker exec bgp vtysh -c 'show bgp ipv4 unicast 203.0.113.7/32'
echo 'zebra:'; docker exec bgp vtysh -c 'show ip route 203.0.113.7/32'
echo 'kernel:'; ip route show 203.0.113.7
echo 'APPL_DB:'; sonic-db-cli APPL_DB hgetall ROUTE_TABLE:203.0.113.7
SWITCH
        echo 'The BGP route needs a next hop that resolves to a discard route.'
        echo 'Without one, a default route can resolve it, here through the management port.'
        ;;
    down)
        "${compose[@]}" down --volumes
        ;;
esac
