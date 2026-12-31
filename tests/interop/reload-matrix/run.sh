#!/usr/bin/env bash
# From the repository root, after cargo build --locked -p rustbgpd -p rustbgpctl --bins:
# bash tests/interop/reload-matrix/run.sh [--filter REGEX] [--seed N]
# Linux with TCP-AO, Docker and uv. PROFILE=release selects optimized binaries.
set -euo pipefail
cd "$(dirname "$0")/../../.."
deps=$(mktemp -d)
trap 'rm -rf "$deps"' EXIT
uv pip install --target "$deps" --python-version 3.12 --only-binary :all: grpcio-tools==1.86.1 tomli-w==1.2.0
bin=$(realpath -e "${BIN:-target/${PROFILE:-debug}}")
# Generate bindings from this tree, never from an installed client package.
docker run --rm --network none --cap-drop ALL --user "$(id -u):$(id -g)" \
    -v "$deps:/deps" -v "$PWD:/repo:ro" -w /repo -e PYTHONPATH=/deps \
    -v "$bin:/bin-under-test:ro" -e BIN=/bin-under-test -e GRPC_ENABLE_FORK_SUPPORT=0 python:3.12-slim \
    sh -ec 'python -Bm grpc_tools.protoc -Iproto --python_out=/deps --grpc_python_out=/deps proto/rustbgpd.proto
            exec python -Bu tests/interop/reload-matrix/run.py "$@"' matrix "$@"
