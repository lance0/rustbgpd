#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/private-reload/PrivateReload
# Keep the temporal graph off disk where possible.
if [[ -z ${TMPDIR:-} && -d /dev/shm && -w /dev/shm ]]; then export TMPDIR=/dev/shm; fi
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

for run in grace withdraw sweep moves; do
    echo "Private reload: $run"
    sed "s/Run = .*/Run = \"$run\"/" "$model.cfg" >"$work/$module.cfg"
    check_model 90s 1
done

# Restore each ordering fault separately. In a negative run only the
# named safety property should be able to fail, not a temporal check.
control() {
    reject "$1" "$3" "/^PROPERTY /d; /^CONSTANT /{s/Run = .*/Run = \"$2\"/; $4;}"
}
control early-marker grace MarkerOrdered 's/EarlyMarker = FALSE/EarlyMarker = TRUE/'
control early-clean withdraw Honest 's/EarlyClean = FALSE/EarlyClean = TRUE/'
control rewind moves Exact 's/Omit = "none"/Omit = "rewind"/'
control baseline moves Exact 's/Omit = "none"/Omit = "baseline"/'
control epoch sweep Exact 's/Omit = "none"/Omit = "epoch"/'
