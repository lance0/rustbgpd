#!/usr/bin/env bash
# Local only. The driver checks for operator-supplied images before deploy.
set -euo pipefail
exec python3 "$(dirname "$0")/vendor_clients.py" rr
