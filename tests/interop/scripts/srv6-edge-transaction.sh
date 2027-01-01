#!/usr/bin/env bash
# Sourced by lab-srv6-vpn-edge-frr.sh after the two-VRF baseline is up.

api_edit() { # name candidate [confirmation seconds]
  local name=$1 candidate=$2 seconds=${3:-0} rc=0
  local plan="$ARTIFACT_DIR/$name-plan.json" apply="$ARTIFACT_DIR/$name-apply.json"
  local -a opts=()
  if (( seconds )); then opts=(--confirm-id "$name" --confirm-timeout "$seconds"); fi
  rbgp_cli --json config plan "$candidate" >"$plan" || rc=$?
  if (( rc != 2 )); then cat "$plan" >&2; fail "unexpected plan exit $rc for $name"; fi
  rbgp_cli --json config apply "$candidate" \
    --expected-runtime-snapshot-token "$(jq -er .runtime_snapshot_token "$plan")" \
    --plan-token "$(jq -er .plan_token "$plan")" "${opts[@]}" >"$apply" || fail "apply $name"
  if (( seconds )); then
    jq -e --arg id "$name" --argjson seconds "$seconds" \
      '.confirmation.confirm_id == $id and .confirmation.timeout_seconds == $seconds' "$apply" >/dev/null || fail "confirmation missing for $name"
  fi
}

api_phase() {
  local candidate=/artifacts/api-red.toml
  cat "$CFG_PARTS/pre-srv6.toml" "$CFG_PARTS/srv6.toml" "$CFG_PARTS/red.toml" >"$ARTIFACT_DIR/api-red.toml"
  neighbor_snapshot api-before
  local up=$NEIGHBOR_UPTIME flaps=$NEIGHBOR_FLAPS
  api_edit srv6-abort "$candidate" 60
  wait_for 25 'committed API removal' red_only_state_ok
  rbgp_cli --json config abort srv6-abort >"$ARTIFACT_DIR/api-abort.json" || fail 'abort removal'
  wait_for 25 'aborted removal restored both tables' baseline_reload_ok
  api_edit srv6-expire "$candidate" 10
  wait_for 9 'unconfirmed API removal' red_only_state_ok
  wait_for 30 'timer restored both tables' baseline_reload_ok
  api_edit srv6-confirm "$candidate" 60
  wait_for 25 'confirmable removal' red_only_state_ok
  rbgp_cli --json config confirm srv6-confirm >"$ARTIFACT_DIR/api-confirm.json" || fail 'confirm removal'
  red_only_state_ok || fail 'confirm changed the committed plan'
  api_edit srv6-restore /etc/rustbgpd/base.toml
  wait_for 25 'API re-add restored both tables' baseline_reload_ok
  assert_neighbor_continuous api-after "$up" "$flaps"
  pass 'VRF transaction: abort, timeout rollback, confirm and re-add without a neighbor reset'
}
