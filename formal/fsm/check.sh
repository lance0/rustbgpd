#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/fsm/Session
source formal/tlc.sh
check_model
sed -n 's/^"FSM \(.*\)"$/\1/p' "$work/model.log" | LC_ALL=C sort -u >"$work/edges"
FSM_VECTORS="$work/edges" cargo test --locked -p rustbgpd-fsm --lib -- --ignored --exact model::replay_tlc_edges | tee "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"

# Before FSM 0.15.0 a TCP loss could leave ConnectRetry armed in Idle.
reject leaked-retry Released '/p = "idle" -> Teardown/s/$/ \\o (IF e = "loss" THEN <<"+R">> ELSE <<>>)/'
reject early-update Handshake '/s.phase = "open_confirm" /s/e = "keepalive"/e \\in {"keepalive", "update"}/'
reject missing-open Handshake 's/<<"-R", "open", "+H"/<<"-R", "+H"/'
reject missing-keepalive Handshake 's/<<"keepalive">> \\o (IF e = "zero"/(IF e = "zero"/'
reject missing-close Released 's/<<"close", "change">>/<<"change">>/'
reject no-promotion CandidateHeld '/^Promote ==/s/{"idle", "connect", "active"}/{"idle"}/'
reject early-send CandidateHeld 's/IF candidate \//IF FALSE \//'
reject keep-both OneWinner 's/IF i # keep THEN Idle/IF i # keep THEN conn[i]/'
reject miss-open-sent OneWinner '/^Collision ==/s/\\in Live$/\\in (Live \\ {"open_sent"})/'
reject miss-open-confirm OneWinner '/^Collision ==/s/\\in Live$/\\in (Live \\ {"open_confirm"})/'
