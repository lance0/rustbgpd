#!/usr/bin/env bash
# Requires release rustbgpd + rbgp, python:3.12-slim and cached Python wheels.
# Prime once: uv pip install --python 3.12 --target TEMP grpcio-tools==1.86.1 googleapis-common-protos==1.76.0
set -euo pipefail
cd "$(dirname "$0")/../../.."
suite=tests/interop/documented-limits
bin=${BIN:-target/release}
tmp=$(mktemp -d)
name=limits-$(cat /proc/sys/kernel/random/uuid)
trap 'docker rm -f "$name" >/dev/null 2>&1 || :; rm -rf "$tmp"' EXIT
uv pip install --offline --python 3.12 --target "$tmp" grpcio-tools==1.86.1 googleapis-common-protos==1.76.0
PYTHONPATH=$tmp uv run --offline --no-project --python 3.12 python -m grpc_tools.protoc -Iproto \
    --python_out="$tmp" --grpc_python_out="$tmp" proto/rustbgpd.proto \
    proto/github.com/openconfig/gnmi/proto/{gnmi/gnmi,gnmi_ext/gnmi_ext}.proto
cases=$(awk '/^def case_/ {sub(/\(.*/, "", $2); print FILENAME, $2}' "$suite"/*.py | grep -E "${1:-.}")
while read -r file test; do
    echo "${file##*/} $test"
    timeout 60 docker run --rm --pull never --network none --name "$name" --init \
        -v "$(realpath -e "$bin/rustbgpd"):/usr/local/bin/rustbgpd:ro" \
        -v "$(realpath -e "$bin/rbgp"):/usr/local/bin/rbgp:ro" \
        -v "$tmp:/deps:ro" -v "$PWD/tests:/tests:ro" -w "/$suite" \
        -e PYTHONPATH=/deps:../../support:../daemon-comparison \
        python:3.12-slim python -Bu -c 'import runpy, sys; runpy.run_path(sys.argv[1])[sys.argv[2]]()' "${file##*/}" "$test"
done <<< "$cases"
