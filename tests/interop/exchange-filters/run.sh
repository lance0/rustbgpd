#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
bin=${BIN:-target/debug}
lab=exchange-$(cat /proc/sys/kernel/random/uuid)
tmp=$(mktemp -d)
trap 'docker rm -f "$lab-rs" "$lab-members" "$lab-image" >/dev/null 2>&1 || :; docker network rm "$lab" >/dev/null; rm -rf "$tmp"' EXIT
# Only the two containers can reach the member addresses. Docker rejects overlaps.
lane=${LANE:-1}
[[ $lane =~ ^[1-9][0-9]?$ ]] || exit 2
v4=10.77.$lane.
v6=fd77:$lane::
docker network create --internal --subnet "${v4}0/24" --gateway "${v4}254" \
    --ipv6 --subnet "${v6}/64" --gateway "${v6}fe" "$lab" >/dev/null
docker create --name "$lab-image" bird:v2.19.3-m104 >/dev/null
for f in bird birdc; do docker cp "$lab-image:/usr/sbin/$f" "$tmp/"; done
common=(--network "$lab" -v "$PWD/tests:/tests:ro" -w /tests/interop/exchange-filters
    -e LAN4="$v4" -e LAN6="$v6"
    -e PYTHONPATH=../daemon-comparison:../../support -e PYTHONDONTWRITEBYTECODE=1)
docker run -d --name "$lab-members" "${common[@]}" --cap-add NET_ADMIN \
    --ip "${v4}2" --ip6 "${v6}2" python:3-slim python members.py >/dev/null
mounts=()
for f in rustbgpd rs-config-render rbgp; do
    mounts+=(-v "$(realpath -e "$bin/$f"):/usr/local/bin/$f:ro")
done
if [[ " $* " == *" --features "* ]]; then
    mounts+=(--cap-add NET_ADMIN)
fi
docker run --name "$lab-rs" "${common[@]}" "${mounts[@]}" --init -e TOKIO_WORKER_THREADS=2 \
    --ip "${v4}1" --ip6 "${v6}1" -v "$tmp:/bird:ro" python:3-slim python -u run.py "$@"
