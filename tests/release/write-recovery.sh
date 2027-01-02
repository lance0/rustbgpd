#!/usr/bin/env bash
# Only the disposable daemon sees the file-operation interposer.
set -euo pipefail
work=$(mktemp -d)
name=recovery-$(cat /proc/sys/kernel/random/uuid)
trap 'docker rm -f "$name" >/dev/null 2>&1 || :; rm -rf "$work"' EXIT
lab=tests/interop/stop-at-every-write
uv pip install --offline --python 3.12 --target "$work" grpcio-tools==1.86.1 googleapis-common-protos==1.76.0
# The interposer needs renames through libc. Keep the candidate's own daemon.
target=$(realpath -m "${CARGO_TARGET_DIR:-target}/write-recovery")
# Cargo ignores RUSTFLAGS when CARGO_ENCODED_RUSTFLAGS is set, even empty.
if [[ ${CARGO_ENCODED_RUSTFLAGS+x} == x ]]; then
    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$'\x1f'}--cfg"$'\x1f'rustix_use_libc
else
    export RUSTFLAGS="${RUSTFLAGS:-} --cfg rustix_use_libc"
fi
cargo build --locked --target-dir "$target" -p rustbgpd --bin rustbgpd
cc -Wall -Werror -shared -fPIC -pthread "$lab/io.c" -o "$work/io.so"
docker run --rm --network none --name "$name" --init --user "$(id -u):$(id -g)" \
    -v "$work:/deps:ro" -v "$PWD/tests:/repo/tests:ro" -v "$PWD/proto:/repo/proto:ro" \
    -v "$target/debug/rustbgpd:/bin/rustbgpd:ro" -v "$BIN/rbgp:/bin/rbgp:ro" \
    -w /repo -e PYTHONPATH=/deps python:3.12-slim \
    python -B "$lab/run.py" --bin /bin --library /deps/io.so
