#!/usr/bin/env bash
# Run from a Linux checkout with the four ci-profile binaries built.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=$(realpath -m "${1:?provide a new output directory}")
shift
mkdir -m 700 "$out"
name=management-load-$$
tmp=$(mktemp -d)
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT
timeout 120 uv pip install --target "$tmp" --python-version 3.12 --only-binary :all: \
    -r tests/interop/api-clients/requirements.txt
timeout 3600 docker run --rm --name "$name" --network none --cpus 16 --memory 24g --memory-swap 24g \
    --user "$(id -u):$(id -g)" -v "$PWD:/src:ro" -v "$tmp:/deps:ro" -v "$out:/out" -w /src \
    -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/deps:/tmp:tests/interop/daemon-comparison:tests/interop/everything-on \
    python:3.12-slim sh -ec '
        python -m grpc_tools.protoc -Iproto -I/deps/grpc_tools/_proto --python_out=/tmp --grpc_python_out=/tmp \
            proto/rustbgpd.proto proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto \
            proto/github.com/openconfig/gnmi/proto/gnmi_ext/gnmi_ext.proto
        exec python -u tests/interop/management-load/run.py --out /out "$@"
    ' sh "$@"
