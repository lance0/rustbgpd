#!/usr/bin/env bash
# Offline proof for the shared polling helpers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)"
TOPO=test-wait-helper
CLEANUP=0

# Satisfy source-time preflight without a daemon or containerlab deployment.
docker() { case "${1:-}" in inspect | ps) ;; *) return 1 ;; esac; }
grpcurl() { :; }
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

delays=()
sleep() { delays+=("$1"); }
calls=0
succeeds_at=1
# shellcheck disable=SC2016 # Deliberately pass shell syntax as a literal argument.
literal_arg='$(exit 99); *'
predicate() {
    calls=$((calls + 1))
    # Argument boundaries and shell metacharacters must survive without eval.
    [ "$#" -eq 3 ] && [ "$1" = 'two words' ] && [ -z "$2" ] \
        && [ "$3" = "$literal_arg" ] || exit 1
    [ "$calls" -ge "$succeeds_at" ]
}

wait_until 3 2 predicate 'two words' '' "$literal_arg"
[ "$calls" -eq 1 ] && [ "${#delays[@]}" -eq 0 ]

calls=0
succeeds_at=3
wait_until 3 2 predicate 'two words' '' "$literal_arg"
[ "$calls" -eq 3 ] && [ "${delays[*]}" = '2 2' ]

calls=0
delays=()
succeeds_at=4
if wait_until 3 1 predicate 'two words' '' "$literal_arg"; then
    echo 'exhausted attempts were reported as success' >&2
    exit 1
fi
[ "$calls" -eq 3 ] && [ "${delays[*]}" = '1 1 1' ]

calls=0
delays=()
if wait_until 0 1 predicate 'two words' '' "$literal_arg"; then
    echo 'zero attempts were reported as success' >&2
    exit 1
fi
[ "$calls" -eq 0 ] && [ "${#delays[@]}" -eq 0 ]
[ "$(wait_until 1 1 printf '%s' 'predicate output')" = 'predicate output' ]

# A live poll must see only newline-terminated records, even if the tail parses.
row='{"epoch":7}'
[ "$(printf '%s\n{"event":"sen' "$row" | complete_jsonl)" = "$row" ]
[ "$(printf '%s\n%s' "$row" "$row" | complete_jsonl)" = "$row" ]
if output=$(printf '%s\n{"event":"sen\n' "$row" | complete_jsonl 2>/dev/null); then
    echo 'accepted a malformed complete record' >&2
    exit 1
fi
[ -z "$output" ]
[ "$(complete_jsonl </dev/null | jq -rs 'last | .epoch // 0')" = 0 ]
[ "$(complete_jsonl </dev/null | jq -cs 'last // {}')" = '{}' ]

# Failed scrapes must preserve their nonzero status and discard the partial
# output from a failed HTTP attempt, so a timeout cannot look complete.
resolve_ip() { printf '192.0.2.10\n'; }
curl() { printf 'partial_curl\n'; return 28; }
wget() { printf 'partial_wget\n'; return 1; }
if out=$(prom_scrape scrape-test 2>/dev/null); then
    echo 'failed prom_scrape reported success' >&2
    exit 1
fi
[ -z "$out" ]

curl() { printf 'partial_curl\n'; return 28; }
wget() { printf 'metric 1\n'; return 0; }
[ "$(prom_scrape scrape-test)" = 'metric 1' ]

curl() { printf 'metric 2\n'; return 0; }
wget() { return 99; }
[ "$(prom_scrape scrape-test)" = 'metric 2' ]

resolve_ip() { :; }
curl() { printf 'metric 3\n'; return 0; }
if out=$(prom_scrape scrape-test 2>/dev/null); then
    echo 'prom_scrape with no management IP reported success' >&2
    exit 1
fi
[ -z "$out" ]

VNI=100
ESI='00:00:00:00:00:00:00:00:00:01'
resolve_ip() { printf '192.0.2.10\n'; }
curl() { return 7; }
wget() { return 1; }
if out=$(prom_value scrape-test metric 2>/dev/null); then
    echo 'prom_value reported success on failed scrape' >&2
    exit 1
fi
[ -z "$out" ]
if out=$(drain_gauge scrape-test link 2>/dev/null); then
    echo 'drain_gauge reported success on failed scrape' >&2
    exit 1
fi
[ -z "$out" ]

# Prober log parsing: require two actual reply icmp_seq values, ignore
# "no answer yet" lines and malformed "bytes from" lines, and preserve
# the maximum missed-probe run for valid logs.
PROBE_INTERVAL_MS=100
PROBER_PREFIX=prober
HR=hr
prober_case=good_zero
docker() {
    if [ "${1:-}" != exec ]; then
        return 0
    fi
    if [ "${3:-}" = sh ]; then
        case "$prober_case" in
            real_*) shift 3; sh "$@" ;;
            *) [ "$prober_case" != dead_before_stop ] ;;
        esac
        return
    fi
    case "$prober_case" in
        good_zero | dead_before_stop)
            printf '%s\n' \
                '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.10 ms' \
                '64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.11 ms'
            ;;
        good_gap)
            printf '%s\n' \
                '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.10 ms' \
                '64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.11 ms' \
                'no answer yet for icmp_seq=3 - timestamp 100' \
                'no answer yet for icmp_seq=4 - timestamp 200' \
                'no answer yet for icmp_seq=5 - timestamp 300' \
                '64 bytes from 192.0.2.1: icmp_seq=6 ttl=64 time=0.12 ms' \
                '64 bytes from 192.0.2.1: icmp_seq=7 ttl=64 time=0.13 ms'
            ;;
        trailing_outage)
            printf '%s\n' \
                '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.10 ms' \
                '64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.11 ms'
            for seq in $(seq 3 42); do
                printf 'no answer yet for icmp_seq=%s - timestamp %s\n' \
                    "$seq" "$((seq * 100))"
            done
            ;;
        missing) return 1 ;;
        empty) : ;;
        one_reply)
            printf '64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.10 ms\n'
            ;;
        malformed_bytes)
            printf 'bytes from truncated\nbytes from too short\n'
            ;;
        unanswered_only)
            printf 'no answer yet for icmp_seq=1 - timestamp 100\n'
            printf 'no answer yet for icmp_seq=2 - timestamp 200\n'
            ;;
        *) return 99 ;;
    esac
}

prober_case=dead_before_stop
if stop_prober tag && prober_max_gap_ms tag >/dev/null; then
    echo 'accepted warmup replies from a dead prober' >&2
    exit 1
fi
prober_case=good_zero
stop_prober tag
[ "$(prober_max_gap_ms tag)" = 0 ]
[ "$(prober_log_gap_stats \
    $'64 bytes from x: icmp_seq=1 ttl=64\nno answer yet for icmp_seq=2\n64 bytes from x: icmp_seq=4 ttl=64')" = '2 2' ]
prober_case=good_gap
[ "$(prober_max_gap_ms tag)" = 300 ]
[ "$(prober_log_gap_stats \
    $'64 bytes from x: icmp_seq=1 ttl=64\n64 bytes from x: icmp_seq=2 ttl=64\nno answer yet for icmp_seq=3\nno answer yet for icmp_seq=4')" = '2 2' ]
prober_case=trailing_outage
[ "$(prober_log_gap_stats "$(docker exec x cat log)")" = '40 2' ]
[ "$(prober_max_gap_ms tag)" = 4000 ]
for prober_case in missing empty one_reply malformed_bytes unanswered_only; do
    if out=$(prober_max_gap_ms tag 2>/dev/null); then
        echo "prober_max_gap_ms accepted $prober_case log" >&2
        exit 1
    fi
    [ -z "$out" ]
done
prober_case=missing
msg=$(prober_max_gap_ms tag 2>&1 >/dev/null || true)
case "$msg" in
    *unreadable*) ;;
    *) echo "missing prober log diagnostic: $msg" >&2; exit 1 ;;
esac
prober_case=empty
msg=$(prober_max_gap_ms tag 2>&1 >/dev/null || true)
case "$msg" in
    *'0 replies'*) ;;
    *) echo "short prober log diagnostic: $msg" >&2; exit 1 ;;
esac

# A real exited ping is a zombie in these containers: kill succeeds for it, so
# stop_prober must reject the zombie before signaling. A live non-ping PID is
# not a prober either.
prober_tmp=$(mktemp -d)
prober_pidfile=
prober_holder=
live=
cleanup_prober() {
    [ -z "${live:-}" ] || kill "$live" 2>/dev/null || true
    [ -z "${prober_holder:-}" ] || kill "$prober_holder" 2>/dev/null || true
    [ -z "${prober_holder:-}" ] || wait "$prober_holder" 2>/dev/null || true
    [ -z "${prober_pidfile:-}" ] || rm -f "$prober_pidfile"
    [ -z "${prober_tmp:-}" ] || rm -rf "$prober_tmp"
}
trap cleanup_prober EXIT
cp "$(type -P sleep)" "$prober_tmp/ping"
PROBER_PREFIX="test-wait-helper-$$"
prober_pidfile="/tmp/${PROBER_PREFIX}-prober-zombie.pid"
cat >"$prober_tmp/zombie.py" <<'PY'
import os
import sys
import time

pid = os.fork()
if pid == 0:
    os.execv(sys.argv[2], [sys.argv[2], "0"])
with open(sys.argv[1], "w") as handle:
    handle.write(str(pid))
time.sleep(30)
PY
python3 "$prober_tmp/zombie.py" "$prober_pidfile" "$prober_tmp/ping" &
prober_holder=$!
zpid=
for _ in $(seq 1 200); do
    if [ -s "$prober_pidfile" ]; then
        zpid=$(cat "$prober_pidfile")
        if [ -r "/proc/$zpid/stat" ] &&
            [ "$(awk '{print $3}' "/proc/$zpid/stat" 2>/dev/null)" = Z ]; then
            break
        fi
    fi
    "$(type -P sleep)" 0.05
done
[ -n "${zpid:-}" ]
[ "$(awk '{print $3}' "/proc/$zpid/stat")" = Z ]
[ "$(cat "/proc/$zpid/comm")" = ping ]
prober_case=real_zombie
if stop_prober zombie; then
    echo 'accepted a zombie ping PID' >&2
    exit 1
fi
"$(type -P sleep)" 30 &
live=$!
printf '%s\n' "$live" >"$prober_pidfile"
prober_case=real_live
if stop_prober zombie; then
    echo 'accepted a live non-ping PID' >&2
    exit 1
fi
kill -0 "$live"
kill "$live" 2>/dev/null || true
wait "$live" 2>/dev/null || true
live=
PROBER_PREFIX=prober

echo 'shared wait helper: PASS'
