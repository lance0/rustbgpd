#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
bin=${BIN:-target/release}
lab=rr-$(cat /proc/sys/kernel/random/uuid)
lane=${LANE:-77}
[[ $lane =~ ^[1-9][0-9]?$ ]] || exit 2
prefix=10.88.$lane
tmp=$(mktemp -d)
trap 'docker rm -f "$lab" "$lab-bird" "$lab-42" "$lab-43" >/dev/null 2>&1 || :; docker network rm "$lab" >/dev/null; rm -rf "$tmp"' EXIT
docker network create --internal --subnet "$prefix.0/24" --gateway "$prefix.254" "$lab" >/dev/null
PYTHONPATH=tests/interop/daemon-comparison python3 -B - "$prefix" >"$tmp/bird.conf" <<'PY'
import bird, sys
p = sys.argv[1]
print(bird.render('rr', p+'.250', {'a': p+'.11', 'x': p+'.12'}, major=2))
PY
docker run --name "$lab-bird" -d --network "$lab" --ip "$prefix.250" \
    -v "$tmp/bird.conf:/bird.conf:ro" bird:v2.20.1-m104 bird -d -c /bird.conf >/dev/null
common=(--network "$lab" --cap-add NET_ADMIN -v "$PWD/tests:/tests:ro" -w /tests/interop/reflector-features
    -e LANE="$lane" -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=../daemon-comparison)
for hop in 42 43; do
    docker run --name "$lab-$hop" -d "${common[@]}" --ip "$prefix.$hop" \
        python:3-slim python -u traffic.py "$hop" >/dev/null
done
docker run --name "$lab" --init "${common[@]}" --ip "$prefix.249" \
    -v "$(realpath -e "$bin/rustbgpd"):/usr/local/bin/rustbgpd:ro" \
    -v "$(realpath -e "$bin/rbgp"):/usr/local/bin/rbgp:ro" \
    python:3-slim sh -ec 'python -c "from speaker import aliases; from lab import ip; aliases({i:ip(i) for i in range(1,41)}, ipv6=None)"; exec python -u run.py "$@"' sh "$@"
