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

# SRv6 uSID lab: each completed KEEP_LAB scenario must leave the shared bridge
# before the next scenario reuses the same underlay addresses.
mkdir -p "$tmp/bin" "$tmp/usid-artifacts"
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$USID_DOCKER_LOG"
if [ -n "${USID_DOCKER_FAIL:-}" ] && [ "$*" = "$USID_DOCKER_FAIL" ]; then
    exit 1
fi
exit 0
EOF
chmod +x "$tmp/bin/docker"
ARTIFACT_DIR="$tmp/usid-artifacts" PATH="$tmp/bin:$PATH" \
    USID_DOCKER_LOG="$tmp/usid-docker.log" KEEP_LAB=1 \
    bash -c '
set -euo pipefail
source <(sed -e "\$d" "$0")
USID_NET=keep-net
USID_CONTAINERS=(keep-pe1 keep-frr)
USID_VOLUMES=(keep-pe1-state)
usid_scenario_teardown
[ "${#USID_CONTAINERS[@]}" -eq 0 ] && [ "${#USID_VOLUMES[@]}" -eq 0 ]
' "$SCRIPTS/lab-srv6-usid-frr.sh"
for container in keep-pe1 keep-frr; do
    grep -Eq "^network disconnect( -f)? keep-net $container$" \
        "$tmp/usid-docker.log" || {
        echo "KEEP_LAB scenario did not disconnect $container from the shared network" >&2
        exit 1
    }
done
[ "$(grep -Ec '^network disconnect' "$tmp/usid-docker.log")" -eq 2 ] || {
    echo "KEEP_LAB scenario disconnected unexpected endpoints" >&2
    exit 1
}

if ARTIFACT_DIR="$tmp/usid-artifacts" PATH="$tmp/bin:$PATH" \
    USID_DOCKER_LOG="$tmp/usid-fail.log" \
    USID_DOCKER_FAIL="network disconnect -f keep-net keep-frr" KEEP_LAB=1 \
    bash -c '
set -euo pipefail
source <(sed -e "\$d" "$0")
USID_NET=keep-net
USID_CONTAINERS=(keep-pe1 keep-frr)
USID_VOLUMES=(keep-pe1-state)
usid_scenario_teardown
echo AFTER_TEARDOWN
' "$SCRIPTS/lab-srv6-usid-frr.sh" >"$tmp/usid-fail.out" 2>"$tmp/usid-fail.err"; then
    echo "disconnect failure was ignored by KEEP_LAB teardown" >&2
    exit 1
fi
if grep -q AFTER_TEARDOWN "$tmp/usid-fail.out"; then
    echo "lab continued after KEEP_LAB disconnect failure" >&2
    exit 1
fi
grep -q "failed to disconnect container keep-frr from keep-net" "$tmp/usid-fail.err" || {
    echo "KEEP_LAB disconnect failure was not reported" >&2
    exit 1
}

run_usid_exit_trap() { # status fail log
    local status=$1 fail=$2 log=$3
    : >"$log"
    ARTIFACT_DIR="$tmp/usid-artifacts" PATH="$tmp/bin:$PATH" \
        USID_DOCKER_LOG="$log" USID_DOCKER_FAIL="$fail" KEEP_LAB=1 \
        bash -c '
set -euo pipefail
source <(sed -e "\$d" "$0")
USID_NET=keep-net
USID_NET_CREATED=1
USID_CONTAINERS=(keep-pe1 keep-frr)
USID_VOLUMES=(keep-pe1-state)
trap usid_cleanup EXIT
exit "$1"
' "$SCRIPTS/lab-srv6-usid-frr.sh" "$status"
}

run_usid_exit_trap 0 "" "$tmp/usid-exit-pass.log" >/dev/null 2>&1
[ "$(grep -Ec '^network disconnect' "$tmp/usid-exit-pass.log")" -eq 2 ] || {
    echo "cleanup trap did not disconnect retained scenario containers" >&2
    exit 1
}
rc=0
run_usid_exit_trap 0 "network disconnect -f keep-net keep-frr" \
    "$tmp/usid-exit-fail0.log" >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 0 ] || {
    echo "cleanup trap ignored KEEP_LAB disconnect failure" >&2
    exit 1
}
rc=0
run_usid_exit_trap 17 "network disconnect -f keep-net keep-frr" \
    "$tmp/usid-exit-fail17.log" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 17 ] || {
    echo "cleanup trap did not preserve exit status after disconnect failure (got $rc)" >&2
    exit 1
}

echo "interop response guards OK"
