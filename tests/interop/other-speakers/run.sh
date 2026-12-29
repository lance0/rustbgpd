#!/bin/sh
# Run one other-speakers case, or the raw-peer checks with --raw.
set -eu
cd "$(dirname "$0")"
if [ "${1:-}" = "--raw" ]; then
    shift
    exec python3 -B raw_check.py "$@"
fi
exec python3 -B run.py "$@"
