#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
# shellcheck disable=SC1091 # root is resolved dynamically above
source "$root/tests/soak/host-lock.sh"
# shellcheck disable=SC1091 # root is resolved dynamically above
source "$root/bench/scale/provenance.sh"
verifier="$root/bench/scale/rrtransport/verify_receipt.py"
manifest="$root/bench/scale/rrtransport/Cargo.toml"
binary="$root/target/scale/rrtransport"
rss_limit_kib=$((2 * 1024 * 1024))
cgroup_peak_limit_bytes=$((4 * 1024 * 1024 * 1024))
cgroup_enforcement_max_bytes=$((5 * 1024 * 1024 * 1024))
classify_rss() {
  local rss=$1 output=$2
  mkdir -p "$output"
  if (( rss > rss_limit_kib )); then
    printf '{"root_failure":"rss_ceiling","observed_kib":%s,"limit_kib":%s}\n' \
      "$rss" "$rss_limit_kib" >"$output/failure.json"
    return 1
  fi
}

read_direct_rss_observation() {
  local process=$1 status
  direct_start_before=absent
  direct_state=absent
  direct_rss=absent
  direct_start_after=absent
  if child_identity "$process"; then direct_start_before=$identity_starttime; fi
  status=$(command cat -- "/proc/$process/status" 2>/dev/null || true)
  direct_state=$(awk '$1=="State:" {print substr($2,1,1)}' <<<"$status")
  [[ -n $direct_state ]] || direct_state=absent
  direct_rss=$(awk '/VmRSS:/ {print $2}' <<<"$status")
  [[ $direct_rss =~ ^[0-9]+$ ]] || direct_rss=absent
  if child_identity "$process"; then direct_start_after=$identity_starttime; fi
}

read_scripted_direct_rss_observation() {
  local _process=$1 snapshot
  snapshot=${scripted_direct_observations[$scripted_direct_index]}
  (( scripted_direct_index += 1 ))
  IFS=, read -r direct_start_before direct_state direct_rss direct_start_after <<<"$snapshot"
}

resolve_direct_rss() {
  local process=$1 expected_start=$2 attempt
  direct_rss_action=reject
  direct_rss_kib=0
  for attempt in 1 2 3; do
    "$direct_rss_observation_reader" "$process"
    if [[ $direct_start_before == absent && $direct_start_after == absent ]]; then
      direct_rss_action=exited
      return
    fi
    if [[ $direct_start_before == "$expected_start" && $direct_start_after == absent ]]; then
      direct_rss_action=exited
      return
    fi
    if [[ $direct_start_before != "$expected_start" ||
      $direct_start_after != "$expected_start" ]]; then
      return
    fi
    if [[ $direct_state == X || $direct_state == Z ]]; then
      direct_rss_action=exited
      return
    fi
    if [[ $direct_rss =~ ^[0-9]+$ ]]; then
      direct_rss_action=sample
      direct_rss_kib=$direct_rss
      return
    fi
    (( attempt < 3 )) && sleep 0.01
  done
}

sample_direct_rss() {
  local process=$1 expected_start=$2 output=$3
  resolve_direct_rss "$process" "$expected_start"
  case $direct_rss_action in
    exited) ;;
    sample)
      (( direct_rss_kib > max_rss )) && max_rss=$direct_rss_kib
      printf 'process_tree_target_rss_sample\t%s\n' "$direct_rss_kib" >>"$output/rss.tsv"
      classify_rss "$direct_rss_kib" "$output"
      ;;
    *)
      echo "tiny sampler observed live process without numeric VmRSS" >&2
      return 1
      ;;
  esac
}

child_identity() {
  local process=$1 stat_line stat_fields
  stat_line=$(command cat -- "/proc/$process/stat" 2>/dev/null) || return 1
  stat_line=${stat_line##*) }
  read -r -a stat_fields <<<"$stat_line"
  (( ${#stat_fields[@]} >= 20 )) || return 1
  identity_pgrp=${stat_fields[2]}
  identity_starttime=${stat_fields[19]}
}

launch_supervised() {
  local log=$1
  shift
  : >"$log"
  supervisor_log=$log
  setsid "$@" >>"$log" 2>&1 &
  pid=$!
}

validate_tiny_gate_identity() {
  local supervisor=$1 expected=$2 ready_pid=$3 ready_exe=$4
  local expected_exe actual_exe state start_before start_after pgrp_before pgrp_after rss
  [[ $ready_pid =~ ^[0-9]+$ && $ready_pid == "$supervisor" ]] || return 1
  kill -0 "$ready_pid" 2>/dev/null || return 1
  state=$(awk '$1=="State:" {print substr($2,1,1)}' "/proc/$ready_pid/status" 2>/dev/null || true)
  [[ -n $state && $state != X && $state != Z ]] || return 1
  child_identity "$ready_pid" || return 1
  start_before=$identity_starttime
  pgrp_before=$identity_pgrp
  expected_exe=$(readlink -f "$expected") || return 1
  actual_exe=$(readlink -f "/proc/$ready_pid/exe") || return 1
  rss=$(awk '/VmRSS:/ {print $2}' "/proc/$ready_pid/status") || return 1
  [[ $rss =~ ^[0-9]+$ ]] || return 1
  child_identity "$ready_pid" || return 1
  start_after=$identity_starttime
  pgrp_after=$identity_pgrp
  [[ $ready_exe == "$expected_exe" && $actual_exe == "$expected_exe" &&
    $start_before == "$start_after" && $pgrp_before == "$supervisor" &&
    $pgrp_after == "$supervisor" ]] || return 1
  tiny_validated_rss=$rss
  tiny_validated_starttime=$start_after
}

await_tiny_startup_gate() {
  local supervisor=$1 expected=$2 ready=$3 go=$4 receipt=$5
  local state identity_status=0 rss go_tmp
  local -a ready_fields=()
  tiny_gate_reason=startup_timeout
  tiny_gate_stop=true
  for _ in {1..1000}; do
    [[ -s $ready ]] && break
    state=$(awk '$1=="State:" {print substr($2,1,1)}' \
      "/proc/$supervisor/status" 2>/dev/null || true)
    if [[ $state == X || $state == Z ]] || ! kill -0 "$supervisor" 2>/dev/null; then
      tiny_gate_reason=pre_ready_exit
      tiny_gate_stop=false
      return 1
    fi
    sleep 0.01
  done
  [[ -s $ready ]] || return 1
  mapfile -t ready_fields <"$ready"
  if (( ${#ready_fields[@]} != 2 )); then
    tiny_gate_reason=invalid_ready_record
    return 1
  fi
  ready_pid=${ready_fields[0]}
  ready_exe=${ready_fields[1]}
  validate_tiny_gate_identity "$supervisor" "$expected" "$ready_pid" "$ready_exe" ||
    identity_status=$?
  if (( identity_status != 0 )); then
    tiny_gate_reason=identity_rejected
    return 1
  fi
  rss=$tiny_validated_rss
  (( rss > max_rss )) && max_rss=$rss
  printf 'process_tree_target_rss_sample\t%s\n' "$rss" >>"$receipt/rss.tsv"
  if ! classify_rss "$rss" "$receipt"; then
    tiny_gate_reason=rss_ceiling
    return 1
  fi
  go_tmp="$go.tmp.$$"
  printf 'go\n' >"$go_tmp"
  mv "$go_tmp" "$go"
  printf 'startup_gate resolution=release pid=%s process_group=%s initial_rss_kib=%s\n' \
    "$ready_pid" "$supervisor" "$rss" >>"$receipt/harness.log"
}

gate_tiny_supervisor() {
  tiny_gate_reason=gate_wait_failed
  tiny_gate_stop=true
  await_tiny_startup_gate "$pid" "$tiny_expected" "$tiny_ready" "$tiny_go" "$receipt"
}

stop_and_reap() {
  local stop=$1 reason=$2 state message
  if [[ $stop == true ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM -- "-$pid" 2>/dev/null || true
    for _ in {1..20}; do
      state=$(awk '$1=="State:" {print substr($2,1,1)}' "/proc/$pid/status" 2>/dev/null || true)
      [[ -z $state || $state == X || $state == Z ]] && break
      sleep 0.1
    done
    kill -KILL -- "-$pid" 2>/dev/null || true
  fi
  if wait "$pid"; then
    attempt_wait_status=0
  else
    attempt_wait_status=$?
  fi
  pid=
  message=$(printf 'sampler_reap reason=%s supervisor_status=%s' "$reason" "$attempt_wait_status")
  printf '%s\n' "$message" >&2
  printf '%s\n' "$message" >>"$supervisor_log"
}

report_tiny_startup_failure() {
  local receipt=$1 reason=$tiny_gate_reason
  stop_and_reap "$tiny_gate_stop" "startup_gate_$reason"
  printf 'startup_gate_failure reason=%s child_status=%s\n' \
    "$reason" "$attempt_wait_status" | tee -a "$receipt/harness.log" >&2
  cat "$receipt/harness.log" >&2
  return 1
}

startup_gate_fixture() {
  local mode=$1 fixture_dir=$2 wrong_binary result group_pid live_members
  rm -rf "$fixture_dir"
  mkdir -p "$fixture_dir/receipt" "$fixture_dir/gate"
  receipt=$fixture_dir/receipt
  tiny_ready=$fixture_dir/gate/ready
  tiny_go=$fixture_dir/gate/go
  tiny_expected="$root/target/debug/rrtransport"
  printf 'observer\trss_kib\n' >"$receipt/rss.tsv"
  max_rss=0
  case $mode in
    delayed-expected)
      # Deliberately exceed the retired wait_exe one-second observation window.
      # shellcheck disable=SC2016 # Expanded by the fixture's bash.
      launch_supervised "$receipt/harness.log" env \
        RRTRANSPORT_STARTUP_READY="$tiny_ready" RRTRANSPORT_STARTUP_GO="$tiny_go" \
        bash -c 'sleep 1.2; exec "$1" rrtiny "$2"' bash "$tiny_expected" "$receipt"
      printf '%s\n' "$pid" >"$fixture_dir/group.pid"
      if ! gate_tiny_supervisor; then
        report_tiny_startup_failure "$receipt" || true
        return 1
      fi
      if wait "$pid"; then result=0; else result=$?; fi
      pid=
      [[ $result == 0 && -s $receipt/phase.json && -e $tiny_go ]]
      ;;
    stable-wrong)
      wrong_binary=$fixture_dir/wrong-rrtransport
      cp "$tiny_expected" "$wrong_binary"
      chmod +x "$wrong_binary"
      # shellcheck disable=SC2016 # Expanded by the fixture's bash.
      launch_supervised "$receipt/harness.log" env \
        RRTRANSPORT_STARTUP_READY="$tiny_ready" RRTRANSPORT_STARTUP_GO="$tiny_go" \
        bash -c 'sleep 1.2; exec "$1" rrtiny "$2"' bash "$wrong_binary" "$receipt"
      group_pid=$pid
      printf '%s\n' "$group_pid" >"$fixture_dir/group.pid"
      if gate_tiny_supervisor; then
        stop_and_reap true false_green_wrong_executable
        echo "stable wrong executable was released" >&2
        return 1
      fi
      report_tiny_startup_failure "$receipt" || true
      printf '%s\n' "$attempt_wait_status" >"$fixture_dir/child.status"
      [[ $tiny_gate_reason == identity_rejected && ! -e $tiny_go && -z $pid ]]
      live_members=$(ps -eo pgid=,stat= --no-headers |
        awk -v group="$group_pid" '$1 == group && $2 !~ /^[XZ]/ {print}')
      [[ -z $live_members ]]
      ;;
    pre-ready-exit)
      launch_supervised "$receipt/harness.log" bash -c \
        'sleep 0.05; printf "pre-ready fixture diagnostic\n"; exit 37'
      printf '%s\n' "$pid" >"$fixture_dir/group.pid"
      if gate_tiny_supervisor; then
        stop_and_reap true false_green_pre_ready_exit
        echo "pre-ready exit was released" >&2
        return 1
      fi
      report_tiny_startup_failure "$receipt" || true
      printf '%s\n' "$attempt_wait_status" >"$fixture_dir/child.status"
      [[ $tiny_gate_reason == pre_ready_exit && $attempt_wait_status == 37 &&
        ! -e $tiny_go && -z $pid ]]
      ;;
    *)
      return 2
      ;;
  esac
  printf '%s\tpass\n' "$mode"
}

stop_reap_fixture() {
  local reason=$1 expected_status=$2 fixture_dir=$3 group_pid live_members signal_trace
  mkdir -p "$fixture_dir"
  # Preserve the already-dead leader proof.
  # shellcheck disable=SC2016 # Expanded by the fixture's bash.
  launch_supervised "$fixture_dir/harness.log" bash -c 'exit "$1"' bash "$expected_status"
  for _ in {1..100}; do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.01
  done
  if kill -0 "$pid" 2>/dev/null; then
    echo "short-lived supervisor remained live" >&2
    return 1
  fi
  signal_trace=$fixture_dir/already-dead-signals.log
  : >"$signal_trace"
  kill() {
    if [[ ${1:-} == -TERM || ${1:-} == -KILL ]]; then
      printf '%s\n' "$1" >>"$signal_trace"
    fi
    builtin kill "$@"
  }
  stop_and_reap true "$reason"
  unset -f kill
  [[ $attempt_wait_status == "$expected_status" && -z $pid && ! -s $signal_trace ]]

  # Prove that a TERM-ignoring descendant cannot survive its leader.
  # shellcheck disable=SC2016 # Expanded by the fixture's bash.
  launch_supervised "$fixture_dir/harness.log" bash -c \
    'status=$1; descendant_file=$2; trap '\''exit "$status"'\'' TERM; bash -c '\''trap "" TERM; while :; do sleep 0.05; done'\'' & printf "%s\n" "$!" >"$descendant_file"; while :; do sleep 0.05; done' \
    bash "$expected_status" "$fixture_dir/descendant.pid"
  group_pid=$pid
  printf '%s\n' "$group_pid" >"$fixture_dir/group.pid"
  for _ in {1..100}; do
    [[ -s $fixture_dir/descendant.pid ]] && break
    sleep 0.01
  done
  [[ -s $fixture_dir/descendant.pid ]]
  stop_and_reap true "$reason"
  [[ $attempt_wait_status == "$expected_status" && -z $pid ]]
  for _ in {1..100}; do
    live_members=$(ps -eo pgid=,stat= --no-headers |
      awk -v group="$group_pid" '$1 == group && $2 !~ /^[XZ]/ {print}')
    [[ -z $live_members ]] && break
    sleep 0.01
  done
  if [[ -n $live_members ]]; then
    kill -KILL -- "-$group_pid" 2>/dev/null || true
    echo "live process-group member survived stop" >&2
    return 1
  fi
  printf '%s\t1\t%s\n' "$reason" "$attempt_wait_status"
}

check_seam() {
  local script=$1 outer verify_call completion scope_run_call
  local direct_rss_call direct_rss_exit direct_rss_resolver host_lock_source
  outer="timeout -k 10 1200 \"\$scr"
  outer+="ipt\" --campaign-inner \"\$output\""
  verify_call="full_ver"
  verify_call+="ify \"\$receipt\""
  completion="printf 'pass\\n' >\"\$output/COMPLETED\""
  scope_run_call="run_scoped_rr1000 \"\$receipt\" \"\$run\""
  direct_rss_call="sample_direct_rss \"\$pid\" \"\$tiny_validated_starttime\" \"\$receipt\""
  direct_rss_exit="[[ \$direct_rss_action != exited ]] || break"
  direct_rss_resolver='resolve_direct_'
  direct_rss_resolver+="rss \"\$process\" \"\$expected_start\""
  host_lock_source="source \"\$root/tests/soak/host-lock.sh\""
  if ! grep -Fq "$outer" "$script" || ! grep -Fq "$verify_call" "$script" ||
    ! grep -Fq "$completion" "$script" ||
    ! grep -Fq "$scope_run_call" "$script" ||
    ! grep -Fq "$direct_rss_call" "$script" ||
    ! grep -Fq "$direct_rss_exit" "$script" ||
    ! grep -Fq "$direct_rss_resolver" "$script" ||
    ! grep -Fxq "$host_lock_source" "$script" ||
    ! grep -Fxq 'acquire_rustbgpd_host_lock' "$script"; then
    echo "runner lacks production verifier/completion/RSS/host-lock seam" >&2
    return 1
  fi
}

require_fenced_cgroup_scope() {
  local probe_unit
  probe_unit="rrtransport-rr1000-probe-$(cat /proc/sys/kernel/random/uuid).scope"
  # shellcheck disable=SC2016 # Expanded inside the scoped shell, not here.
  if systemd-run --user --scope --quiet --unit="$probe_unit" \
    -p MemoryMax=64M -p MemorySwapMax=0 -p OOMPolicy=stop -- \
    sh -c 'cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
      test -r "$cg/memory.peak" && test -r "$cg/memory.events" &&
      test "$(cat "$cg/memory.swap.max")" = 0' >/dev/null 2>&1; then
    return 0
  fi
  echo "INVALID: dedicated systemd user scope with cgroup v2 memory.peak and memory.swap.max=0 is required" >&2
  return 2
}

capture_outer_scope_result() {
  local unit=$1 scope_rc=$2 receipt=$3 systemd_result
  # Preserve independent systemd scope Result so an OOM that kills the supervisor
  # before scope.json is written still classifies as FAIL, never INVALID.
  systemd_result=$(systemctl --user show "$unit" -p Result --value 2>/dev/null || true)
  printf '{"schema":1,"unit":"%s","scope_rc":%s,"systemd_result":"%s"}\n' \
    "$unit" "$scope_rc" "${systemd_result:-unknown}" >"$receipt/scope-outer.json"
  systemctl --user reset-failed "$unit" 2>/dev/null || true
}

run_scoped_rr1000() {
  local receipt=$1 _run=$2 unit scope_rc=0
  unit="rrtransport-rr1000-$(cat /proc/sys/kernel/random/uuid).scope"
  systemd-run --user --scope --quiet --unit="$unit" \
    -p "MemoryMax=$cgroup_enforcement_max_bytes" \
    -p MemorySwapMax=0 \
    -p OOMPolicy=stop -- \
    python3 "$verifier" --run-scope "$receipt" "$unit" "$binary" \
      --grade-limit-bytes "$cgroup_peak_limit_bytes" \
      --enforcement-max-bytes "$cgroup_enforcement_max_bytes" \
      --timeout-secs 300 -- rr1000 "$receipt" || scope_rc=$?
  capture_outer_scope_result "$unit" "$scope_rc" "$receipt"
  return "$scope_rc"
}

full_verify() {
  local receipt=$1
  python3 "$verifier" "$receipt" --full --v3
}

run_grouped_commit_fixture() {
  RRTRANSPORT_GROUPED_COMMIT_OUTPUT="$1/grouped-commit.json" \
    RRTRANSPORT_GROUPED_COMMIT_PEERS="$2" RRTRANSPORT_GROUPED_COMMIT_PREFIXES="$3" \
    cargo test --manifest-path "$manifest" --locked \
      rr1000::tests::grouped_commit_receipt_fixture -- --exact
  [[ -s $1/grouped-commit.json ]]
}

host_state() {
  local prefix=$1
  mapfile -t "${prefix}_governors" < <(sort -u /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor)
  printf -v "${prefix}_load" '%s' "$(cut -d' ' -f1 /proc/loadavg)"
  printf -v "${prefix}_pswpin" '%s' "$(awk '$1=="pswpin" {print $2}' /proc/vmstat)"
  printf -v "${prefix}_pswpout" '%s' "$(awk '$1=="pswpout" {print $2}' /proc/vmstat)"
  printf -v "${prefix}_competitors" '%s' "$(ps -eo pid=,comm= --no-headers | awk -v self="$$" '
    $1 != self && ($2 == "cargo" || $2 == "rustc" || $2 == "rustbgpd" ||
    $2 == "rrtransport" || $2 == "reloadstall" || $2 == "perf" ||
    $2 ~ /^rrharness/ || $2 ~ /^route_paging/ || $2 ~ /^rib_nlri_build/ ||
    $2 ~ /^nlri_build/ || $2 ~ /^codec/ ||
    $2 ~ /^fanout/ || $2 ~ /^inbound_attrs/ || $2 ~ /^rib_ops/ ||
    $2 ~ /^policy_eval/ || $2 ~ /^explain_snapsho/ || $2 ~ /^bgperf/ ||
    $2 == "bird" || $2 == "bird6" || $2 == "bgpd" || $2 == "openbgpd" ||
    $2 == "gobgpd" || $2 == "zebra" || $2 == "frr" || $2 == "ospfd" ||
    $2 == "staticd") { print $2 }' || true)"
}

require_quiet() {
  local prefix=$1 cpus load_name competitors_name load competitors
  local -n governors_ref="${prefix}_governors"
  load_name="${prefix}_load"
  competitors_name="${prefix}_competitors"
  load=${!load_name}
  competitors=${!competitors_name}
  cpus=$(nproc)
  [[ ${governors_ref[*]} == performance ]] &&
    awk -v load1="$load" -v cpus="$cpus" 'BEGIN {exit !(load1 < cpus/4)}' &&
    [[ -z $competitors ]]
}

cleanup() {
  if [[ -n ${pid:-} ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM -- "-$pid" 2>/dev/null || true
    for _ in {1..20}; do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL -- "-$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

wait_exe() {
  local process=$1 expected=$2
  for _ in {1..100}; do
    [[ $(readlink -f "/proc/$process/exe" 2>/dev/null || true) == "$expected" ]] && return
    kill -0 "$process" 2>/dev/null || break
    sleep 0.01
  done
  echo "PID $process did not exec expected binary $expected" >&2
  return 1
}
on_int() { exit 130; }
on_term() { exit 143; }
trap cleanup EXIT
trap on_int INT
trap on_term TERM

case ${1:-} in
  --check-seam)
    [[ $# == 2 ]] || exit 2
    check_seam "$2"
    exit
    ;;
  --require-quiet-fixture)
    [[ $# == 4 ]] || exit 2
    # shellcheck disable=SC2034 # require_quiet reads these by prefix.
    fixture_governors=("$2")
    # shellcheck disable=SC2034 # require_quiet reads these by prefix.
    fixture_load=$3
    # shellcheck disable=SC2034 # require_quiet reads these by prefix.
    fixture_competitors=$4
    require_quiet fixture && exit
    exit 1
    ;;
  --classify-rss)
    [[ $# == 3 ]] || exit 2
    classify_rss "$2" "$3"
    exit
    ;;
  --child-identity-fixture)
    [[ $# == 2 ]] || exit 2
    if child_identity "$2"; then
      printf 'present\t%s\n' "$identity_starttime"
    else
      echo absent
    fi
    exit
    ;;
  --sample-direct-rss-observations)
    (( $# >= 4 )) || exit 2
    receipt=$2; sample_status=0
    mkdir -p "$receipt"
    printf 'checkpoint\trss_kib\n' >"$receipt/rss.tsv"
    max_rss=0
    scripted_direct_observations=("${@:4}")
    scripted_direct_index=0
    direct_rss_observation_reader=read_scripted_direct_rss_observation
    sample_direct_rss 4242 "$3" "$receipt" || sample_status=$?
    printf '%s\t%s\t%s\n' "$direct_rss_action" "$direct_rss_kib" "$max_rss"
    exit "$sample_status"
    ;;
  --capture-outer-scope-result)
    [[ $# == 4 ]] || exit 2
    capture_outer_scope_result "$2" "$3" "$4"
    exit
    ;;
  --stop-reap-fixture)
    [[ $# == 4 ]] || exit 2
    stop_reap_fixture "$2" "$3" "$4"
    exit
    ;;
  --startup-gate-fixture)
    [[ $# == 3 ]] || exit 2
    cargo build --manifest-path "$manifest" --locked
    startup_gate_fixture "$2" "$3"
    exit
    ;;
  --real-smoke)
    [[ $# == 2 ]] || exit 2
    cargo build --manifest-path "$manifest" --locked
    receipt=$2
    rm -rf "$receipt"
    mkdir -p "$receipt"
    tiny_binary="$root/target/debug/rrtransport"
    tiny_binary_sha256=$(provenance_sha256_file "$tiny_binary") || exit 1
    run_grouped_commit_fixture "$receipt" 4 100
    printf 'observer\trss_kib\n' >"$receipt/rss.tsv"
    tiny_ready=$receipt/.startup-ready
    tiny_go=$receipt/.startup-go
    tiny_expected=$tiny_binary
    launch_supervised "$receipt/harness.log" env \
      RRTRANSPORT_STARTUP_READY="$tiny_ready" RRTRANSPORT_STARTUP_GO="$tiny_go" \
      "$tiny_binary" rrtiny "$receipt"
    provenance_require_sha256 "$tiny_binary" "$tiny_binary_sha256" || exit 1
    max_rss=0
    if ! gate_tiny_supervisor; then
      report_tiny_startup_failure "$receipt" || true
      exit 1
    fi
    direct_rss_observation_reader=read_direct_rss_observation
    while kill -0 "$pid" 2>/dev/null; do
      sample_direct_rss "$pid" "$tiny_validated_starttime" "$receipt" || exit 1
      [[ $direct_rss_action != exited ]] || break
      sleep 0.05
    done
    if ! wait "$pid"; then
      echo "tiny real-TCP harness failed" >&2
      cat "$receipt/harness.log" >&2
      pid=
      exit 1
    fi
    pid=
    provenance_require_sha256 "$tiny_binary" "$tiny_binary_sha256" || exit 1
    rm -f "$tiny_ready" "$tiny_go"
    cp "$receipt/phase.json" "$receipt/phase.saved"
    printf '{"schema":1,"scope_mode":"unavailable_smoke"}\n' >"$receipt/scope.json"
    python3 "$verifier" "$receipt" --write-rss "$max_rss"
    head=$(git -C "$root" rev-parse HEAD)
    printf '{"commit":"%s","governors":["performance"],"load_before":"fixture","load_after":"fixture","pswpin_before":0,"pswpin_after":0,"pswpout_before":0,"pswpout_after":0,"rustc":"fixture","host":"fixture","competitors":[],"rrtransport_binary_sha256":"%s"}\n' \
      "$head" "$tiny_binary_sha256" >"$receipt/provenance.json"
    python3 "$verifier" "$receipt" --tiny --v3
    exit
    ;;
  --campaign-inner)
    [[ $# == 2 ]] || exit 2
    output=$2
    campaign_inner=1
    ;;
esac

if [[ -z ${campaign_inner:-} ]]; then
  [[ $# == 1 ]] || { echo "usage: $0 OUTPUT" >&2; exit 2; }
  output=$1
  script=$0
  check_seam "$script"
  timeout -k 10 1200 "$script" --campaign-inner "$output"
  exit
fi
[[ $output = /* && $output != "$root"/* ]] || { echo "output must be absolute and outside repo" >&2; exit 1; }
[[ ! -e $output ]] || { echo "output must not already exist" >&2; exit 1; }
acquire_rustbgpd_host_lock
[[ $(ulimit -n) -ge 4096 ]] || { echo "need at least 4096 FDs" >&2; exit 1; }
available=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
(( available >= 16 * 1024 * 1024 )) || { echo "need 16 GiB available" >&2; exit 1; }
[[ -z $(git -C "$root" status --porcelain) ]] || { echo "tree must be clean" >&2; exit 1; }

head_before=$(git -C "$root" rev-parse HEAD)
require_fenced_cgroup_scope
timeout -k 10 300 cargo build --locked --profile scale -p rrtransport
binary_sha256=$(provenance_sha256_file "$binary") || exit 1
mkdir -p "$output"; campaign_started=$SECONDS
run_grouped_commit_fixture "$output" 1000 100000
chmod 0444 "$output/grouped-commit.json"
before_load=''
after_load=''
before_pswpin=''
after_pswpin=''
before_pswpout=''
after_pswpout=''
for run in 1 2 3; do
  (( SECONDS - campaign_started < 1200 )) || { echo "campaign deadline" >&2; exit 1; }
  host_state before
  require_quiet before || { echo "host not quiet before attempt" >&2; exit 1; }
  receipt="$output/run-$run"; mkdir -p "$receipt"
  cp "$output/grouped-commit.json" "$receipt/grouped-commit.json"
  printf 'observer\trss_kib\n' >"$receipt/rss.tsv"
  provenance_require_sha256 "$binary" "$binary_sha256" || exit 1
  scope_rc=0
  run_scoped_rr1000 "$receipt" "$run" || scope_rc=$?
  if [[ ! -f $receipt/scope.json ]]; then
    # Let full_verify inspect scope-outer.json first so a supervisor-losing OOM
    # grades FAIL (exit 1) while any other launch failure grades INVALID (exit 2).
    full_verify "$receipt"
    exit 2
  fi
  provenance_require_sha256 "$binary" "$binary_sha256" || exit 1
  head_after=$(git -C "$root" rev-parse HEAD)
  [[ -z $(git -C "$root" status --porcelain) ]] || { echo "tree dirtied during run" >&2; exit 1; }
  [[ $head_before == "$head_after" ]] || { echo "HEAD changed during run" >&2; exit 1; }
  host_state after
  require_quiet after || { echo "host not quiet after attempt" >&2; exit 1; }
  [[ $before_pswpin == "$after_pswpin" && $before_pswpout == "$after_pswpout" ]] || { echo "swap I/O changed" >&2; exit 1; }
  printf '{"commit":"%s","governors":["performance"],"load_before":"%s","load_after":"%s","pswpin_before":%s,"pswpin_after":%s,"pswpout_before":%s,"pswpout_after":%s,"rustc":"%s","host":"%s","competitors":[],"rrtransport_binary_sha256":"%s"}\n' \
    "$head_before" "$before_load" "$after_load" "$before_pswpin" "$after_pswpin" "$before_pswpout" "$after_pswpout" "$(rustc -V)" "$(uname -srvmo)" "$binary_sha256" >"$receipt/provenance.json"
  # Only assemble rss.json when the scoped child exited cleanly without a recorded breach/OOM;
  # otherwise let full_verify classify any surviving scope breach/OOM as FAIL before checking phase.json.
  if [[ -f $receipt/phase.json ]] && python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); a=s.get("memory_after") or {}; sys.exit(0 if s.get("exit")==0 and all((a.get("memory.events."+k) or 0)==0 for k in ("max","oom","oom_kill","oom_group_kill")) and (a.get("memory.peak") or 0)<=s.get("grade_limit_bytes",0) else 1)' "$receipt/scope.json" 2>/dev/null; then
    max_rss=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sampler_max_rss_kib"])' "$receipt/scope.json")
    python3 "$verifier" "$receipt" --write-rss "$max_rss" || true
  fi
  full_verify "$receipt"
done
printf 'pass\n' >"$output/COMPLETED"
