#!/usr/bin/env bash
# rerun.sh must refuse an undersized host before it starts anything, and must
# report a leg that did not finish together with the limit it reached.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
kit=$root/bench/scale/matrix/rerun.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

outcome() { # EXPECTED STATUS LOG
    local got
    rm -rf "$tmp/cell"
    mkdir "$tmp/cell"
    [ -z "$2" ] || printf '%s\n' "$2" >"$tmp/cell/status"
    printf '%s\n' "$3" >"$tmp/cell/reloadstall.log"
    echo '{"workload":{"inputs":{"HARNESS_TIMEOUT_SECS":"600","RSS_LIMIT_GIB":"9"}}}' >"$tmp/cell/provenance.json"
    got=$("$kit" --self-test-outcome "$tmp/cell")
    [ "$got" = "$1" ] || { printf 'want: %s\n got: %s\n' "$1" "$got" >&2; exit 1; }
}
when=2026-01-01T00:00:00Z
up='established 50/50 in 1.0s'
outcome $'finished\treload 2 completion_s: p50=1' pass "$up"$'\nreload 2 completion_s: p50=1'
outcome $'DID NOT FINISH: time limit of 600 s for the leg\t'"$up" "fail rc=124 $when" "$up"
outcome $'DID NOT FINISH: time limit of 600 s for the leg\t'"$up" "fail rc=137 $when" "$up"
outcome $'DID NOT FINISH: daemon memory limit of 9 GiB RSS\tno session milestone' "fail rc=99 $when" ''
outcome $'DID NOT FINISH: STALLED a/b\t'"$up" "fail rc=1 $when" "$up"$'\nSTALLED a|b'
outcome $'DID NOT FINISH: runner error rc=1; see the leg log\t'"$up" "fail rc=1 $when" "$up"
outcome $'INVALID: writes left a gap\t'"$up" "fail rc=3 $when" "$up"$'\nINVALID: writes left a gap'
outcome $'DID NOT FINISH: the leg was interrupted\tno session milestone' '' ''

# One CPU is too few for either mode; the refusal says what is needed.
mkdir "$tmp/bin"
printf '#!/bin/sh\necho 1\n' >"$tmp/bin/nproc"
chmod +x "$tmp/bin/nproc"
for mode in '' --smoke; do
    need=32
    [ -z "$mode" ] || need=4
    if PATH="$tmp/bin:$PATH" "$kit" ${mode:+"$mode"} "$tmp/out" >"$tmp/log" 2>&1; then exit 1; fi
    grep -Fq "REFUSED  1 usable CPUs, need $need" "$tmp/log"
    grep -Fq 'nothing was started' "$tmp/log"
    [ ! -e "$tmp/out" ]
done

# The kit builds the images the runner and the verifier expect.
python3 - "$root" <<'PY'
from pathlib import Path
import re
import runpy
import subprocess
import sys

root = Path(sys.argv[1])
kit = (root / "bench/scale/matrix/rerun.sh").read_text()
runner = (root / "bench/scale/matrix/run-matrix.sh").read_text()
pins = dict(re.findall(r"^(BIRD_VERSION|GOBGP_VERSION|OPENBGPD_IMAGE)=(\S+)", kit, re.M))
built = {
    "bird": f"localhost/rustbgpd-rerun/bird:{pins['BIRD_VERSION']}",
    "gobgp": f"localhost/rustbgpd-rerun/gobgp:{pins['GOBGP_VERSION']}",
    "openbgpd": pins["OPENBGPD_IMAGE"],
}
verifier = runpy.run_path(str(root / "bench/scale/matrix/verify-provenance.py"), run_name="verifier")
assert verifier["COMPETITOR_GENERATIONS"]["rerun"] == built
resolve = "competitor_image_ref() {" + runner.split("competitor_image_ref() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
for cell, image in built.items():
    out = subprocess.run(
        ["bash", "-c", f"{resolve}COMPETITOR_GENERATION=rerun competitor_image_ref {cell}"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == image, (cell, out, image)
PY

# GoBGP generations are complete files that differ only in policy, and the BIRD
# tuning hooks reach the config.
gen=$root/bench/scale/reloadstall
python3 "$gen/gen-gobgp-scenario.py" 201 "$tmp/gobgp" >/dev/null
cmp "$tmp/gobgp/gobgpd.conf" "$tmp/gobgp/gen-a.conf"
sh -n "$tmp/gobgp/reload.sh"
grep -Fxq 'cli neighbor all softresetout' "$tmp/gobgp/reload.sh"
[ "$(sed -n 's/.*communities-list = \["\(.*\)"\].*/\1/p' "$tmp/gobgp/gen-b.conf")" = 65400:2000 ]
python3 - "$tmp/gobgp" <<'PY'
from pathlib import Path
import sys
import tomllib

a, b = (tomllib.loads((Path(sys.argv[1]) / f"gen-{g}.conf").read_text()) for g in "ab")
assert len(a["neighbors"]) == 201
assert a["neighbors"][200]["config"] == {"neighbor-address": "127.1.1.1", "peer-as": 64712}
assert a["neighbors"] == b["neighbors"] and a["global"] == b["global"]
assert a["policy-definitions"] != b["policy-definitions"]
assert a["defined-sets"] != b["defined-sets"]
PY
GEN_BIRD_TABLE_OPTIONS='export settle time 1 ms 2 ms;' GEN_BIRD_CHANNEL_OPTIONS='import table on;' \
    python3 "$gen/gen-bird-scenario.py" 1 "$tmp/bird" 1790 8 /etc/bird rerun >/dev/null
grep -Fxq 'ipv4 table master4 { export settle time 1 ms 2 ms; };' "$tmp/bird/bird.conf"
grep -Fxq '        import table on;' "$tmp/bird/bird.conf"
echo 'matrix rerun kit: ok'
