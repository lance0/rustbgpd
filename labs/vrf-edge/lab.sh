#!/usr/bin/env bash
# lab: vrf-edge  slug: vrf-edge
# summary: Shut down one customer session and check that another VRF keeps the same prefix.
#
set -euo pipefail

if [[ $# != 1 ]]; then
    echo 'usage: lab.sh up|verify|break|explain|down' >&2
    exit 2
fi
case "$1" in
    up|verify|break|explain|down) ;;
    *) echo "unknown vrf-edge phase: $1" >&2; exit 2 ;;
esac

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
compose=(docker compose --project-name rustbgpd-lab-vrf-edge
    --file "$repo_root/labs/vrf-edge/docker-compose.yml")

prefix=198.51.100.0/24
rb() {
    "${compose[@]}" exec -T edge rbgp "$@"
}

edge_ip() {
    "${compose[@]}" exec -T edge ip "$@"
}

customer_blue() {
    "${compose[@]}" exec -T customer-blue vtysh "$@"
}

# With no next hop, require the prefix to be absent, not merely different.
check_fib() {
    edge_ip -j route show table "$1" exact "$prefix" | python3 -c '
import json, sys
rows = json.load(sys.stdin)
via = sys.argv[1]
if not via:
    sys.exit(rows != [])
sys.exit(not (len(rows) == 1 and rows[0].get("gateway") == via
    and rows[0].get("protocol") == "bgp" and rows[0].get("dev")))
' "${2:-}"
}

check_customer() {
    local vrf=$1 address=$2 table=$3 state=$4
    rb --json neighbor --vrf "$vrf" | python3 -c '
import json, sys
vrf, address, state = sys.argv[1:]
rows = json.load(sys.stdin)
sys.exit(not (len(rows) == 1 and rows[0].get("address") == address
    and rows[0].get("vrf") == vrf and not rows[0].get("stale")
    and (rows[0]["state"] == "Established") == (state == "up")))
' "$vrf" "$address" "$state" || return 1
    if [[ $state == down ]]; then
        empty_rib --vrf "$vrf" || return 1
        check_fib "$table"
    else
        rb --json rib --vrf "$vrf" --prefix "$prefix" --explain | python3 -c '
import json, sys
data = json.load(sys.stdin)
best = data.get("best_route") or {}
sys.exit(not (best.get("prefix") == sys.argv[1]
    and best.get("peer_address") == best.get("next_hop") == sys.argv[2]
    and best.get("best") is True and data.get("candidates") == []))
' "$prefix" "$address" || return 1
        check_fib "$table" "$address"
    fi
}

empty_rib() {
    rb --json rib "$@" --prefix "$prefix" | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin) != [])
'
}

verify() {
    check_customer blue 10.213.0.2 4101 "$1" || return 1
    check_customer red 10.214.0.2 4102 up || return 1
    check_fib main || return 1
    empty_rib || return 1
    # Policy totals, unlike per-term statistics, include VRF peers.
    rb metrics | awk -v state="$1" '
        /^bgp_policy_routes_total\{/ && /direction="import"/ && /action="permit"/ && $NF > 0 {
            if (/peer="vrf=blue\/10\.213\.0\.2"/) blue = 1
            if (/peer="vrf=red\/10\.214\.0\.2"/) red = 1
        }
        END { exit !(red && (blue || state == "down")) }
    '
}

wait_for() {
    local attempt
    for ((attempt = 0; attempt < 60; attempt++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    echo "Timed out waiting for $*. Run 'just lab vrf-edge explain' or 'just lab vrf-edge down'." >&2
    return 1
}

case "$1" in
    up)
        echo 'Building and starting the VRF edge lab.'
        "${compose[@]}" up -d --build --force-recreate
        wait_for verify up
        echo 'Ready: blue and red each install 198.51.100.0/24 from their own customer.'
        ;;
    verify)
        if ! verify up; then
            echo 'Verification failed: expected both customers Established and each VRF to install 198.51.100.0/24 only from its own customer, with nothing in the main table or global RIB.' >&2
            exit 1
        fi
        echo 'Verified: blue and red select and install 198.51.100.0/24 independently; the global table has no route.'
        ;;
    break)
        echo 'Shutting the customer-blue BGP session.'
        customer_blue -c 'configure terminal' -c 'router bgp 65101' \
            -c 'neighbor 10.213.0.1 shutdown'
        wait_for verify down
        echo 'blue withdrew 198.51.100.0/24 from its RIB and FIB; red still installs it. Diagnose the changed VRF: just lab vrf-edge explain'
        ;;
    explain)
        for vrf in blue red; do
            rb neighbor --vrf "$vrf"
            if empty_rib --vrf "$vrf"; then
                echo "No route selected in $vrf."
            else
                rb rib --vrf "$vrf" --prefix "$prefix" --explain
            fi
            edge_ip route show vrf "vrf-$vrf"
        done
        echo 'Kernel FIB, main table (must have no 198.51.100.0/24):'
        edge_ip route show table main
        echo 'Global RIB (must have no 198.51.100.0/24):'
        rb rib --prefix 198.51.100.0/24
        ;;
    down)
        "${compose[@]}" down --volumes
        ;;
esac
