#!/usr/bin/env bash
# From the repository root after cargo build --profile ci --bin rustbgpd:
# bash tests/interop/everything-on/run.sh --histories 1000 --jobs 8
# bash tests/interop/everything-on/run.sh --full --seconds 7200
set -euo pipefail
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
uv venv --quiet "$tmp/env"
py=$tmp/env/bin/python
uv pip install --quiet --python "$py" grpcio-tools==1.86.1
export PYTHONPATH=$tmp:tests/interop/daemon-comparison
"$py" -Bm grpc_tools.protoc -Iproto --python_out="$tmp" --grpc_python_out="$tmp" \
    proto/rustbgpd.proto proto/github.com/openconfig/gnmi/proto/{gnmi/gnmi,gnmi_ext/gnmi_ext}.proto
if [[ ${1:-} == --observers ]]; then
    shift
    export PYTHONPATH=$PYTHONPATH:tests/interop/everything-on
    "$py" -Bu tests/interop/observer-histories/observe.py "$@"
else
    "$py" -Bu tests/interop/everything-on/run.py "$@"
fi
