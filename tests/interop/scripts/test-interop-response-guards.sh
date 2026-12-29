#!/usr/bin/env bash
# Offline proof for interop scripts' JSON response and interface-query guards.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)"
SCRIPTS="$ROOT/tests/interop/scripts"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

extract_jq_routes() {
    python3 - "$1" <<'PY'
import re, sys
matches = re.findall(r"jq -er '([^']*\.routes[^']*)'", open(sys.argv[1]).read())
if len(matches) != 1:
    raise SystemExit(f"{sys.argv[1]}: expected one routes jq filter, got {len(matches)}")
print(matches[0])
PY
}

expect_jq() {
    local filter=$1 input=$2 expected=$3 rc=0 out
    out=$(jq -er "$filter" <<<"$input" 2>/dev/null) || rc=$?
    if [ "$expected" = fail ]; then
        if [ "$rc" -eq 0 ]; then
            echo "accepted unreadable response: $input (output: $out)" >&2
            exit 1
        fi
    elif [ "$rc" -ne 0 ] || [ "$out" != "$expected" ]; then
        echo "wrong result for $input: rc=$rc output=$out expected=$expected" >&2
        exit 1
    fi
}

for script in test-m1-frr.sh test-m3-frr.sh; do
    filter=$(extract_jq_routes "$SCRIPTS/$script")
    expect_jq "$filter" 'null' fail
    expect_jq "$filter" '{}' 0
    expect_jq "$filter" '{"routes":[]}' 0
    expect_jq "$filter" '{"routes":[1]}' 1
    expect_jq "$filter" '{"routes":"bad"}' fail
    expect_jq "$filter" 'not json' fail
done

# m53: either interface query failing must fail the combined inspection.
ip_cmd=$(python3 - "$SCRIPTS/test-m53-bgp-unnumbered-frr.sh" <<'PY'
import re, sys
matches = re.findall(r"sh -lc '([^']*eth1[^']*)'", open(sys.argv[1]).read())
if len(matches) != 1:
    raise SystemExit(f"expected one fabric interface query, got {len(matches)}")
print(matches[0])
PY
)
mkdir -p "$tmp/bin"
cat >"$tmp/bin/ip" <<'EOF'
#!/bin/sh
case "$*" in
    *"dev eth1"*)
        [ -z "${FAIL_ETH1:-}" ] || exit 1
        [ -z "${INET_ETH1:-}" ] || echo '    inet 10.0.0.1/30 scope global eth1'
        ;;
    *"dev eth2"*)
        [ -z "${FAIL_ETH2:-}" ] || exit 1
        [ -z "${INET_ETH2:-}" ] || echo '    inet 10.0.0.2/30 scope global eth2'
        ;;
esac
EOF
chmod +x "$tmp/bin/ip"

run_ip_cmd() {
    env PATH="$tmp/bin:$PATH" FAIL_ETH1="${FAIL_ETH1:-}" INET_ETH1="${INET_ETH1:-}" \
        FAIL_ETH2="${FAIL_ETH2:-}" INET_ETH2="${INET_ETH2:-}" sh -lc "$ip_cmd"
}

out=$(run_ip_cmd)
[ -z "$out" ]
if FAIL_ETH1=1 run_ip_cmd >/dev/null 2>&1; then
    echo "eth1 query failure was hidden by a successful eth2 query" >&2
    exit 1
fi
if FAIL_ETH2=1 run_ip_cmd >/dev/null 2>&1; then
    echo "eth2 query failure was ignored" >&2
    exit 1
fi
if ! INET_ETH2=1 run_ip_cmd | grep -q ' inet '; then
    echo "IPv4 address on eth2 was not reported" >&2
    exit 1
fi

# m68: every status except 0 (present) and 1 (absent) is a query failure.
cond=$(python3 - "$SCRIPTS/test-m68-evpn-type5-gwip-overlay-index-frr.sh" <<'PY'
import sys
lines = [line.strip() for line in open(sys.argv[1]) if line.startswith('if ') and 'vrf_rc' in line and 'kernel_rc' in line]
if len(lines) != 1 or not lines[0].endswith('; then'):
    raise SystemExit(f"expected one vrf/kernel condition, got {lines!r}")
print(lines[0])
PY
)
m68_branch() {
    local vrf_rc=$1 kernel_rc=$2
    # shellcheck disable=SC2016
    eval "$cond
        printf 'query-failure\\n'
    else
        printf 'otherwise\\n'
    fi"
}
for pair in '2 1' '1 2' '5 1' '1 5' '3 4'; do
    read -r vrf_rc kernel_rc <<<"$pair"
    [ "$(m68_branch "$vrf_rc" "$kernel_rc")" = query-failure ] || {
        echo "status pair $pair was not treated as a query failure" >&2
        exit 1
    }
done
for pair in '1 1' '0 1' '1 0' '0 0'; do
    read -r vrf_rc kernel_rc <<<"$pair"
    [ "$(m68_branch "$vrf_rc" "$kernel_rc")" = otherwise ] || {
        echo "status pair $pair was wrongly treated as a query failure" >&2
        exit 1
    }
done

echo "interop response guards OK"
