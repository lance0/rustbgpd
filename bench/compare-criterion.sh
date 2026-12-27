#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Compare Criterion benchmarks between two git refs using a pinned CPU core.

Usage:
  bench/compare-criterion.sh [options]

Options:
  --base REF              Baseline ref to benchmark first (default: origin/main)
  --head REF              Head ref to compare against baseline (default: HEAD)
  --package NAME          Cargo package to benchmark (default: rustbgpd-rib)
  --bench NAME            Criterion bench target (default: rib_ops)
  --features LIST         Cargo feature list forwarded to both refs
  --filter TEXT           Criterion benchmark filter, for example adj_rib_in_insert
  --harness-ref REF       Git ref supplying one benchmark source file to both sides
  --harness-path PATH     Repository-relative */benches/*.rs file paired with
                          --harness-ref; both installed copies are verified
  --core CPU              CPU core passed to taskset -c (default: 0)
  --attempts N            Number of A/B attempts with alternating order to
                          dampen base/head cache-warming bias (default: 1).
                          Odd attempts run base first, even attempts run head
                          first. Even N fully cancels first-vs-second bias.
  --out-dir PATH          Output directory (default: target/bench-compare)
  --fanout-gate-out PATH  After the run, require the exact pinned fanout gate
                          matrix and write a sanitized fail-closed receipt to
                          this new path. This mode requires the fanout bench
                          in rustbgpd-transport with feature bench-internals,
                          two attempts on CPU 5, taskset, and the performance
                          governor.
  --allow-dirty           Allow a dirty worktree; refs still resolve to commits
  --no-taskset            Run without taskset pinning
  --require-performance   Fail if the selected CPU is not using performance governor
  --fail-on-regression    Exit non-zero when any row is a confident regression:
                          completed attempts >= --verdict-min-attempts,
                          min..max entirely above zero, the last-run 95% CI
                          entirely above zero, stddev below
                          --regression-max-stddev-pct, and mean delta >=
                          --regression-threshold-pct. Rows that clear the delta
                          but whose 95% CI straddles zero stay advisory
                          (`ci-straddles-zero`).
  --regression-threshold-pct PCT
                          Mean head-vs-base delta needed for a confident
                          regression verdict (default: 3).
  --regression-max-stddev-pct PCT
                          Maximum across-attempt delta stddev for a confident
                          verdict; noisier rows stay inconclusive (default: 10).
  --verdict-min-attempts N
                          Minimum completed A/B attempts before verdicts can
                          fail the run; must be at least 2 because verdicts use
                          across-attempt stddev/min..max (default: 3).
  --relink-control        Compare --base against a relinked copy of itself
                          instead of --head. The control pads the rib crate so
                          measured functions move by an offset that must not be
                          a multiple of 64 bytes, verified from symbol addresses;
                          fixed function alignment is disabled for this control.
                          Supported for rustbgpd-rib rib_ops only.
  --build-only            Build the selected side(s), run the symbol checks
                          that apply, and stop before running any benchmark.
                          Use with --no-taskset for a quick build check.
  --keep-worktrees        Leave temporary git worktrees in the output directory
  -h, --help              Show this help

Examples:
  bench/compare-criterion.sh \
    --base v0.24.0 \
    --head HEAD \
    --core 8 \
    --package rustbgpd-rib \
    --bench rib_ops \
    --filter adj_rib_in_insert

  bench/compare-criterion.sh \
    --base origin/main \
    --head perf/my-branch \
    --core 8 \
    --package rustbgpd-wire \
    --bench codec
EOF
}

base_ref="origin/main"
head_ref="HEAD"
head_ref_explicit=0
package="rustbgpd-rib"
bench_name="rib_ops"
filter=""
features=""
harness_ref=""
harness_path=""
core="0"
attempts=1
out_root="target/bench-compare"
fanout_gate_out=""
allow_dirty=0
use_taskset=1
require_performance=0
keep_worktrees=0
fail_on_regression=0
regression_threshold_pct="3"
regression_max_stddev_pct="10"
verdict_min_attempts=3
relink_control=0
build_only=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)
      base_ref="${2:?missing value for --base}"
      shift 2
      ;;
    --head)
      head_ref="${2:?missing value for --head}"
      head_ref_explicit=1
      shift 2
      ;;
    --package)
      package="${2:?missing value for --package}"
      shift 2
      ;;
    --bench)
      bench_name="${2:?missing value for --bench}"
      shift 2
      ;;
    --filter)
      filter="${2:?missing value for --filter}"
      shift 2
      ;;
    --features)
      features="${2:?missing value for --features}"
      shift 2
      ;;
    --harness-ref)
      harness_ref="${2:?missing value for --harness-ref}"
      shift 2
      ;;
    --harness-path)
      harness_path="${2:?missing value for --harness-path}"
      shift 2
      ;;
    --core)
      core="${2:?missing value for --core}"
      shift 2
      ;;
    --attempts)
      attempts="${2:?missing value for --attempts}"
      shift 2
      ;;
    --out-dir)
      out_root="${2:?missing value for --out-dir}"
      shift 2
      ;;
    --fanout-gate-out|--lan395-gate-out)
      # --lan395-gate-out is a retained, undocumented alias for historical invocations.
      fanout_gate_out="${2:?missing value for $1}"
      shift 2
      ;;
    --allow-dirty)
      allow_dirty=1
      shift
      ;;
    --no-taskset)
      use_taskset=0
      shift
      ;;
    --require-performance)
      require_performance=1
      shift
      ;;
    --fail-on-regression)
      fail_on_regression=1
      shift
      ;;
    --regression-threshold-pct)
      regression_threshold_pct="${2:?missing value for --regression-threshold-pct}"
      shift 2
      ;;
    --regression-max-stddev-pct)
      regression_max_stddev_pct="${2:?missing value for --regression-max-stddev-pct}"
      shift 2
      ;;
    --verdict-min-attempts)
      verdict_min_attempts="${2:?missing value for --verdict-min-attempts}"
      shift 2
      ;;
    --relink-control)
      relink_control=1
      shift
      ;;
    --build-only)
      build_only=1
      shift
      ;;
    --keep-worktrees)
      keep_worktrees=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

repo="$(git rev-parse --show-toplevel)"
cd "$repo"

if [[ "$allow_dirty" -eq 0 ]]; then
  if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
    echo "error: worktree is dirty; commit/stash changes or pass --allow-dirty" >&2
    exit 1
  fi
fi

base_sha="$(git rev-parse --verify "${base_ref}^{commit}")"
base_short="$(git rev-parse --short=12 "$base_sha")"
is_rib_ops=0
if [[ "$package" == "rustbgpd-rib" && "$bench_name" == "rib_ops" ]]; then
  is_rib_ops=1
fi
if [[ "$relink_control" -eq 1 ]]; then
  [[ "$is_rib_ops" -eq 1 ]] || {
    echo "error: --relink-control is supported only for rustbgpd-rib rib_ops" >&2
    exit 2
  }
  [[ "$head_ref_explicit" -eq 0 ]] || {
    echo "error: --head cannot be used with --relink-control" >&2
    exit 2
  }
  arch="$(uname -m)"
  if [[ "$arch" != "x86_64" ]]; then
    echo "error: --relink-control padding uses x86 instruction bytes and is supported only on x86_64 (got ${arch})" >&2
    exit 2
  fi
  head_ref="relinked(${base_ref})"
  head_sha="$base_sha"
  head_short="$base_short"
else
  head_sha="$(git rev-parse --verify "${head_ref}^{commit}")"
  head_short="$(git rev-parse --short=12 "$head_sha")"
fi
align_functions=0
if [[ "$is_rib_ops" -eq 1 && "$relink_control" -eq 0 ]]; then
  align_functions=1
fi
symbol_check=0
if [[ "$is_rib_ops" -eq 1 ]]; then
  symbol_check=1
fi
bench_strip=""
if [[ "$is_rib_ops" -eq 1 ]]; then
  bench_strip="none"
fi
relink_shift_ok=""
symbol_alignment_ok=""
base_bench_binary=""
head_bench_binary=""
base_bench_binary_sha256=""
head_bench_binary_sha256=""
if [[ "$symbol_check" -eq 1 ]] && ! command -v nm >/dev/null 2>&1; then
  echo "error: nm not found; required to verify rib_ops symbol addresses" >&2
  exit 1
fi

if [[ -n $harness_ref || -n $harness_path ]]; then
  harness_enabled=1
  [[ -n $harness_ref && -n $harness_path ]] || {
    echo "error: --harness-ref and --harness-path must be provided together" >&2
    exit 2
  }
  [[ $harness_path =~ ^([A-Za-z0-9._+@-]+/)*benches/[A-Za-z0-9._+@-]+\.rs$ \
    && "/${harness_path}/" != *"/../"* \
    && "/${harness_path}/" != *"/./"* ]] || {
    echo "error: --harness-path must be a safe repository-relative */benches/*.rs path" >&2
    exit 2
  }
  command -v sha256sum >/dev/null 2>&1 || {
    echo "error: sha256sum not found; required for fixed-harness verification" >&2
    exit 1
  }
  harness_sha="$(git rev-parse --verify "${harness_ref}^{commit}")"
  harness_object="${harness_sha}:${harness_path}"
  [[ $(git cat-file -t "$harness_object" 2>/dev/null) == blob ]] || {
    echo "error: fixed harness is not a blob at ${harness_ref}:${harness_path}" >&2
    exit 2
  }
  harness_mode="$(git ls-tree "$harness_sha" -- "$harness_path" | awk '{print $1}')"
  [[ $harness_mode == 100644 || $harness_mode == 100755 ]] || {
    echo "error: fixed harness must be a regular git file at ${harness_ref}:${harness_path}" >&2
    exit 2
  }
  harness_blob="$(git rev-parse "$harness_object")"
  harness_sha256="$(git cat-file blob "$harness_object" | sha256sum | awk '{print $1}')"
else
  harness_enabled=0
  harness_sha=""
  harness_object=""
  harness_mode=""
  harness_blob=""
  harness_sha256=""
fi
base_original_harness_blob=""
base_original_harness_sha256=""
base_installed_harness_blob=""
base_installed_harness_sha256=""
base_harness_overlay=""
head_original_harness_blob=""
head_original_harness_sha256=""
head_installed_harness_blob=""
head_installed_harness_sha256=""
head_harness_overlay=""

if [[ -n $fanout_gate_out ]]; then
  [[ $package == rustbgpd-transport \
    && $bench_name == fanout \
    && $filter == distribute_fanout \
    && $features == bench-internals \
    && $core == 5 \
    && $attempts == 2 \
    && $use_taskset == 1 \
    && $require_performance == 1 \
    && $fail_on_regression == 0 \
    && $regression_threshold_pct == 3 \
    && $regression_max_stddev_pct == 10 \
    && $verdict_min_attempts == 3 \
    && $harness_enabled == 0 ]] || {
    echo "error: --fanout-gate-out requires the rustbgpd-transport fanout bench, filter distribute_fanout, feature bench-internals, two attempts on CPU 5, taskset, --require-performance, and the default generic verdict settings" >&2
    echo "       fixed-harness overlays are not permitted in exact fanout gate mode" >&2
    exit 2
  }
  [[ ! -e $fanout_gate_out && ! -L $fanout_gate_out ]] || {
    echo "error: fanout gate receipt path already exists: ${fanout_gate_out}" >&2
    exit 2
  }
  "$repo/bench/scale/compare-rrharness.sh" \
    --validate-only --base "$base_sha" --head "$head_sha" \
    --pin "$repo/bench/scale/rebaseline/lan395-run-pin.env" \
    --diff-path crates/rib/src/manager/distribution/mod.rs
fi

if [[ "$use_taskset" -eq 1 ]] && ! command -v taskset >/dev/null 2>&1; then
  echo "error: taskset not found; install util-linux or pass --no-taskset" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not found; required for Criterion JSON summary" >&2
  exit 1
fi

gov_file="/sys/devices/system/cpu/cpu${core}/cpufreq/scaling_governor"
governor="unknown"
if [[ -r "$gov_file" ]]; then
  governor="$(<"$gov_file")"
fi
if [[ "$require_performance" -eq 1 && "$governor" != "performance" ]]; then
  echo "error: cpu${core} governor is '${governor}', expected 'performance'" >&2
  exit 1
fi
if [[ "$governor" != "performance" ]]; then
  echo "warning: cpu${core} governor is '${governor}', not 'performance'" >&2
fi

if ! [[ "$attempts" =~ ^[0-9]+$ ]] || [[ "$attempts" -lt 1 ]]; then
  echo "error: --attempts must be a positive integer (got '${attempts}')" >&2
  exit 1
fi
if ! [[ "$verdict_min_attempts" =~ ^[0-9]+$ ]] || [[ "$verdict_min_attempts" -lt 2 ]]; then
  echo "error: --verdict-min-attempts must be an integer >= 2 (got '${verdict_min_attempts}')" >&2
  exit 1
fi
if ! python3 - "$regression_threshold_pct" <<'PY'
import sys
try:
    threshold = float(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.exit(0 if threshold > 0 else 1)
PY
then
  echo "error: --regression-threshold-pct must be a positive number (got '${regression_threshold_pct}')" >&2
  exit 1
fi
if ! python3 - "$regression_max_stddev_pct" <<'PY'
import sys
try:
    threshold = float(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.exit(0 if threshold > 0 else 1)
PY
then
  echo "error: --regression-max-stddev-pct must be a positive number (got '${regression_max_stddev_pct}')" >&2
  exit 1
fi

# Host-level mutex with any concurrent soak / other perf workload.
# The bench host is shared between this workflow and the soak runner;
# letting both run at once would corrupt every reading from both. The
# soak harnesses under `tests/soak/` acquire the same lock via
# `tests/soak/host-lock.sh`; the path and acquisition here must stay in
# sync with that helper. Always lock (creating the lock dir if needed):
# an earlier "skip when ${HOME}/.local/state is absent" gate silently
# disabled the mutex on the shared box, where that dir did not exist, so
# a soak and the nightly bench ran unprotected. The soak runner and this
# bench runner run as the same user, so the per-user default path
# resolves to one shared file. Exit 75 (EX_TEMPFAIL — host busy) on
# contention so an unattended caller can skip rather than fail red.
host_lock="${RUSTBGPD_HOST_LOCK:-${HOME}/.local/state/rustbgpd-host.lock}"
if [[ "$build_only" -eq 0 ]]; then
  mkdir -p "$(dirname "$host_lock")"
  touch "$host_lock"
  exec {host_lock_fd}>"$host_lock"
  if ! flock -n "$host_lock_fd"; then
    echo "error: ${host_lock} is held by another process (soak or bench)" >&2
    echo "       wait for it to finish or remove the lock if stale" >&2
    exit 75
  fi
  echo "acquired host lock: ${host_lock}"
else
  # Build-only runs take no exclusive lock: they must not block other work.
  # Run them directly or under `hostlock run` to share the build lock.
  echo "build-only: no exclusive host lock taken"
fi

if [[ "$relink_control" -eq 1 ]]; then
  run_prefix="$(date -u +%Y%m%dT%H%M%SZ)-${base_short}-relink-control-${package}-${bench_name}"
else
  run_prefix="$(date -u +%Y%m%dT%H%M%SZ)-${base_short}-vs-${head_short}-${package}-${bench_name}"
fi
case "$out_root" in
  /*) out_parent="$out_root" ;;
  *) out_parent="${repo}/${out_root}" ;;
esac
mkdir -p "$out_parent"
run_dir="$(mktemp -d "${out_parent}/${run_prefix}.XXXXXX")"
run_id="$(basename "$run_dir")"
base_dir="${run_dir}/base"
head_dir="${run_dir}/head"
# Per-side target dirs — never share one CARGO_TARGET_DIR between the
# two worktrees. Cargo names a path crate's artifacts with a metadata
# hash whose package-id component is stable-hashed RELATIVE to the
# workspace root, so base/ and head/ produce IDENTICAL artifact
# filenames for any crate whose name/version/features/dep-graph are
# unchanged between the refs. Both worktrees are checked out before
# either side builds, so whichever side builds second passes cargo's
# mtime freshness check against the first side's rlib (sources older
# than the artifact) and silently links it: a mixed-tree build. That
# either fails the compile (new source against a stale rlib) or —
# worse — quietly benches the first side's code on both sides.
# Separate target dirs make the collision structurally impossible;
# Criterion data still lands in one shared tree via CRITERION_HOME
# (the attempt-N-base/-head baseline names keep the sides apart) so
# the summariser reads a single directory.
base_target_dir="${run_dir}/target-base"
head_target_dir="${run_dir}/target-head"
criterion_home="${run_dir}/criterion"
log_dir="${run_dir}/logs"
summary_file="${run_dir}/summary.md"
metadata_file="${run_dir}/metadata.txt"

mkdir -p "$log_dir" "$base_target_dir" "$head_target_dir" "$criterion_home"

cleanup() {
  if [[ "$keep_worktrees" -eq 0 ]]; then
    git worktree remove --force "$base_dir" >/dev/null 2>&1 || true
    git worktree remove --force "$head_dir" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Creating detached worktrees under ${run_dir}"
git worktree add --detach "$base_dir" "$base_sha" >/dev/null
git worktree add --detach "$head_dir" "$head_sha" >/dev/null

install_fixed_harness() {
  local worktree="$1"
  local source_sha="$2"
  local side="$3"
  local source_object="${source_sha}:${harness_path}"
  local original_blob="missing"
  local original_sha256="missing"
  local installed_blob
  local installed_sha256
  local overlay
  local status_file="${run_dir}/.${side}-harness-status"
  local -a dirty=()

  if git cat-file -e "$source_object" 2>/dev/null; then
    [[ $(git cat-file -t "$source_object") == blob ]] || {
      echo "error: ${side} harness path is not a blob at ${source_object}" >&2
      exit 1
    }
    original_blob="$(git rev-parse "$source_object")"
    original_sha256="$(git cat-file blob "$source_object" | sha256sum | awk '{print $1}')"
  fi

  GIT_LITERAL_PATHSPECS=1 git -C "$worktree" \
    checkout "$harness_sha" -- "$harness_path"
  installed_blob="$(git -C "$worktree" hash-object -- "$harness_path")"
  installed_sha256="$(sha256sum "${worktree}/${harness_path}" | awk '{print $1}')"
  [[ $installed_blob == "$harness_blob" && $installed_sha256 == "$harness_sha256" ]] || {
    echo "error: ${side} fixed harness differs from selected ${harness_object}" >&2
    exit 1
  }

  if ! git -C "$worktree" status --porcelain=v1 -z --untracked-files=all \
    >"$status_file"; then
    rm -f "$status_file"
    echo "error: cannot inspect ${side} fixed-harness overlay" >&2
    exit 1
  fi
  mapfile -d '' -t dirty <"$status_file"
  rm -f "$status_file"
  if (( ${#dirty[@]} == 0 )); then
    overlay="clean"
  elif (( ${#dirty[@]} == 1 )) && [[ ${dirty[0]:3} == "$harness_path" ]]; then
    overlay="overlaid"
  else
    echo "error: ${side} fixed-harness overlay dirtied unexpected paths:" >&2
    printf '  %s\n' "${dirty[@]}" >&2
    exit 1
  fi

  printf -v "${side}_original_harness_blob" '%s' "$original_blob"
  printf -v "${side}_original_harness_sha256" '%s' "$original_sha256"
  printf -v "${side}_installed_harness_blob" '%s' "$installed_blob"
  printf -v "${side}_installed_harness_sha256" '%s' "$installed_sha256"
  printf -v "${side}_harness_overlay" '%s' "$overlay"
}

if [[ -n $harness_ref ]]; then
  install_fixed_harness "$base_dir" "$base_sha" base
  install_fixed_harness "$head_dir" "$head_sha" head
fi

rib_symbol_patterns=(
  "=<rustbgpd_rib::attr_intern::AttrInternTable>::intern"
  "=<rustbgpd_rib::attr_intern::AttrInternTable>::gc"
  "=<rustbgpd_rib::adj_rib_in::AdjRibIn>::withdraw_vpn"
  "<rustbgpd_rib::loc_rib::LocRib>::recompute"
)

configure_bench_env() {
  if [[ -n "$bench_strip" ]]; then
    export CARGO_PROFILE_BENCH_STRIP="$bench_strip"
  fi
  if [[ "$align_functions" -eq 1 ]]; then
    if [[ ${CARGO_ENCODED_RUSTFLAGS+x} == x ]]; then
      local sep
      sep="$(printf '\037')"
      export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+${CARGO_ENCODED_RUSTFLAGS}${sep}}-C${sep}llvm-args=-align-all-functions=6"
    else
      export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C llvm-args=-align-all-functions=6"
    fi
  fi
}

inject_relink_padding() {
  local worktree="$1"
  local source_file="${worktree}/crates/rib/src/lib.rs"
  [[ -f "$source_file" ]] || {
    echo "error: relink control target source missing: ${source_file}" >&2
    exit 1
  }
  python3 - "$source_file" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
last_inner = -1
for index, line in enumerate(lines):
    if line.startswith("#!["):
        last_inner = index
if last_inner < 0:
    sys.exit(f"error: no crate-level attributes found in {path}")
block = """
// Placement-control padding added only to this detached temporary worktree.
#[allow(unsafe_code)]
#[inline(never)]
fn __rib_bench_relink_padding() {
    unsafe {
        core::arch::asm!(".skip 32, 0x90", options(nomem, nostack, preserves_flags));
    }
}
#[used]
static __RIB_BENCH_RELINK_PADDING: fn() = __rib_bench_relink_padding;
"""
lines.insert(last_inner + 1, block)
path.write_text("".join(lines), encoding="utf-8")
PY
}

build_bench_binary() {
  local worktree="$1"
  local target_dir="$2"
  local json_file="$3"
  local log_file="$4"
  local -a feature_args=()
  if [[ -n "$features" ]]; then
    feature_args=(--features "$features")
  fi

  (
    cd "$worktree"
    configure_bench_env
    echo "+ CARGO_TARGET_DIR=$target_dir CRITERION_HOME=$criterion_home cargo bench --no-run -p $package --bench $bench_name"
    CARGO_TARGET_DIR="$target_dir" CRITERION_HOME="$criterion_home" \
      cargo bench -p "$package" "${feature_args[@]}" \
        --bench "$bench_name" --no-run --message-format=json >"$json_file"
  ) >"$log_file" 2>&1

  python3 - "$json_file" "$bench_name" <<'PY'
import json
import sys

path = None
with open(sys.argv[1], encoding="utf-8", errors="replace") as handle:
    for line in handle:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if item.get("reason") != "compiler-artifact":
            continue
        target = item.get("target") or {}
        if target.get("name") == sys.argv[2] and "bench" in (target.get("kind") or []):
            if item.get("executable"):
                path = item["executable"]
if path is None:
    sys.exit("error: cargo did not report a bench executable")
print(path)
PY
}

symbol_args() {
  local pattern
  for pattern in "${rib_symbol_patterns[@]}"; do
    printf '%s\n' "--symbol" "$pattern"
  done
}

build_and_check_symbols() {
  local json_base="${log_dir}/build-base.json"
  local json_head="${log_dir}/build-head.json"
  local log_base="${log_dir}/build-base.log"
  local log_head="${log_dir}/build-head.log"

  base_bench_binary="$(build_bench_binary "$base_dir" "$base_target_dir" "$json_base" "$log_base")"
  head_bench_binary="$(build_bench_binary "$head_dir" "$head_target_dir" "$json_head" "$log_head")"
  base_bench_binary_sha256="$(sha256sum "$base_bench_binary" | awk '{print $1}')"
  head_bench_binary_sha256="$(sha256sum "$head_bench_binary" | awk '{print $1}')"

  if [[ "$symbol_check" -eq 0 ]]; then
    return
  fi

  local base_nm="${log_dir}/base.nm"
  local head_nm="${log_dir}/head.nm"
  nm -n -C --defined-only "$base_bench_binary" >"$base_nm"
  nm -n -C --defined-only "$head_bench_binary" >"$head_nm"
  local -a args=()
  mapfile -t args < <(symbol_args)

  if [[ "$relink_control" -eq 1 ]]; then
    local shift_log="${log_dir}/symbol-shift.txt"
    if ! python3 "$repo/bench/check-symbol-shift.py" "${args[@]}" \
      "$base_nm" "$head_nm" >"$shift_log"; then
      cat "$shift_log" >&2
      echo "error: relink control did not move measured functions by a non-multiple of 64 bytes" >&2
      exit 1
    fi
    cat "$shift_log"
    relink_shift_ok=1
  else
    local side nm_file align_log
    for side in base head; do
      if [[ "$side" == "base" ]]; then
        nm_file="$base_nm"
      else
        nm_file="$head_nm"
      fi
      align_log="${log_dir}/symbol-alignment-${side}.txt"
      if ! python3 "$repo/bench/check-symbol-shift.py" --expect-aligned \
        "${args[@]}" "$nm_file" >"$align_log"; then
        cat "$align_log" >&2
        echo "error: aligned build symbols are not 64-byte aligned (${side})" >&2
        exit 1
      fi
      cat "$align_log"
    done
    symbol_alignment_ok=1
  fi
}

write_metadata() {
  {
    echo "run_id=${run_id}"
    echo "base_ref=${base_ref}"
    echo "base_sha=${base_sha}"
    echo "head_ref=${head_ref}"
    echo "head_sha=${head_sha}"
    echo "package=${package}"
    echo "bench=${bench_name}"
    echo "filter=${filter}"
    echo "features=${features}"
    echo "core=${core}"
    echo "attempts=${attempts}"
    echo "fail_on_regression=${fail_on_regression}"
    echo "regression_threshold_pct=${regression_threshold_pct}"
    echo "regression_max_stddev_pct=${regression_max_stddev_pct}"
    echo "verdict_min_attempts=${verdict_min_attempts}"
    echo "governor=${governor}"
    echo "use_taskset=${use_taskset}"
    echo "base_target_dir=${base_target_dir}"
    echo "head_target_dir=${head_target_dir}"
    echo "criterion_dir=${criterion_home}"
    echo
    echo "harness_enabled=${harness_enabled}"
    echo "harness_ref=${harness_ref}"
    echo "harness_path=${harness_path}"
    echo "harness_sha=${harness_sha}"
    echo "harness_mode=${harness_mode}"
    echo "harness_blob=${harness_blob}"
    echo "harness_sha256=${harness_sha256}"
    echo "base_original_harness_blob=${base_original_harness_blob}"
    echo "base_original_harness_sha256=${base_original_harness_sha256}"
    echo "base_installed_harness_blob=${base_installed_harness_blob}"
    echo "base_installed_harness_sha256=${base_installed_harness_sha256}"
    echo "base_harness_overlay=${base_harness_overlay}"
    echo "head_original_harness_blob=${head_original_harness_blob}"
    echo "head_original_harness_sha256=${head_original_harness_sha256}"
    echo "head_installed_harness_blob=${head_installed_harness_blob}"
    echo "head_installed_harness_sha256=${head_installed_harness_sha256}"
    echo "head_harness_overlay=${head_harness_overlay}"
    echo
    echo "aligned_functions=${align_functions}"
    echo "bench_strip=${bench_strip}"
    echo "relink_control=${relink_control}"
    echo "build_only=${build_only}"
    echo "symbol_check=${symbol_check}"
    echo "relink_shift_ok=${relink_shift_ok}"
    echo "symbol_alignment_ok=${symbol_alignment_ok}"
    echo "base_bench_binary=${base_bench_binary}"
    echo "head_bench_binary=${head_bench_binary}"
    echo "base_bench_binary_sha256=${base_bench_binary_sha256}"
    echo "head_bench_binary_sha256=${head_bench_binary_sha256}"
    echo
    uname -a
    echo
    rustc -Vv
    echo
    cargo -V
    echo
    if [[ -r /proc/cpuinfo ]]; then
      grep -m1 -E 'model name|Hardware' /proc/cpuinfo || true
    fi
    if command -v sysctl >/dev/null 2>&1; then
      sysctl kernel.perf_event_paranoid 2>/dev/null || true
    fi
  } >"$metadata_file"
}

run_bench() {
  local worktree="$1"
  local target_dir="$2"
  local log_file="$3"
  shift 3

  (
    cd "$worktree"
    configure_bench_env
    echo "+ CARGO_TARGET_DIR=$target_dir CRITERION_HOME=$criterion_home $*"
    if [[ "$use_taskset" -eq 1 ]]; then
      CARGO_TARGET_DIR="$target_dir" CRITERION_HOME="$criterion_home" \
        taskset -c "$core" "$@"
    else
      CARGO_TARGET_DIR="$target_dir" CRITERION_HOME="$criterion_home" "$@"
    fi
  ) 2>&1 | tee "$log_file"
}

if [[ "$relink_control" -eq 1 ]]; then
  inject_relink_padding "$head_dir"
fi
if [[ "$is_rib_ops" -eq 1 || "$build_only" -eq 1 ]]; then
  build_and_check_symbols
fi
write_metadata
if [[ "$build_only" -eq 1 ]]; then
  echo "build-only check passed: aligned_functions=${align_functions} relink_control=${relink_control}"
  exit 0
fi

# Attempt loop. Odd attempts run base first then head; even attempts
# run head first then base. Cache and codegen state warm during the
# first bench; alternating ordering lets the across-attempt mean
# cancel that bias. Each ref's run uses `--save-baseline` only — not
# `--baseline` — because criterion rejects the two flags combined
# ("an argument cannot be used with one or more of the other
# specified arguments"). Deltas are computed from the saved-baseline
# medians in the summariser, so the sign convention stays head-vs-base
# regardless of which ref ran first.
build_args() {
  local baseline_name="$1"
  printf '%s\n%s\n' "--save-baseline" "$baseline_name"
  if [[ -n "$filter" ]]; then
    printf '%s\n' "$filter"
  fi
}

cargo_feature_args=()
if [[ -n $features ]]; then
  cargo_feature_args=(--features "$features")
fi

for attempt in $(seq 1 "$attempts"); do
  if (( attempt % 2 == 1 )); then
    order="base-first"
  else
    order="head-first"
  fi

  base_baseline="attempt-${attempt}-base"
  head_baseline="attempt-${attempt}-head"

  mapfile -t base_args < <(build_args "$base_baseline")
  mapfile -t head_args < <(build_args "$head_baseline")

  echo "===== attempt ${attempt} / ${attempts} (order: ${order}) ====="

  if [[ "$order" == "base-first" ]]; then
    echo "[attempt ${attempt}] Running base ${base_ref} (${base_short})"
    run_bench "$base_dir" "$base_target_dir" "${log_dir}/attempt-${attempt}-base.log" \
      cargo bench -p "$package" "${cargo_feature_args[@]}" \
        --bench "$bench_name" -- "${base_args[@]}"
    echo "[attempt ${attempt}] Running head ${head_ref} (${head_short})"
    run_bench "$head_dir" "$head_target_dir" "${log_dir}/attempt-${attempt}-head.log" \
      cargo bench -p "$package" "${cargo_feature_args[@]}" \
        --bench "$bench_name" -- "${head_args[@]}"
  else
    echo "[attempt ${attempt}] Running head ${head_ref} (${head_short})"
    run_bench "$head_dir" "$head_target_dir" "${log_dir}/attempt-${attempt}-head.log" \
      cargo bench -p "$package" "${cargo_feature_args[@]}" \
        --bench "$bench_name" -- "${head_args[@]}"
    echo "[attempt ${attempt}] Running base ${base_ref} (${base_short})"
    run_bench "$base_dir" "$base_target_dir" "${log_dir}/attempt-${attempt}-base.log" \
      cargo bench -p "$package" "${cargo_feature_args[@]}" \
        --bench "$bench_name" -- "${base_args[@]}"
  fi
done

CRITERION_DIR="$criterion_home" \
SUMMARY_FILE="$summary_file" \
ATTEMPTS="$attempts" \
BASE_SHA="$base_sha" \
HEAD_SHA="$head_sha" \
BASE_SHORT="$base_short" \
HEAD_SHORT="$head_short" \
RUN_ID="$run_id" \
METADATA_FILE="$metadata_file" \
FAIL_ON_REGRESSION="$fail_on_regression" \
REGRESSION_THRESHOLD_PCT="$regression_threshold_pct" \
REGRESSION_MAX_STDDEV_PCT="$regression_max_stddev_pct" \
VERDICT_MIN_ATTEMPTS="$verdict_min_attempts" \
python3 - <<'PY'
import json
import os
import statistics
import sys
from collections import Counter
from pathlib import Path

criterion_dir = Path(os.environ["CRITERION_DIR"])
summary_file = Path(os.environ["SUMMARY_FILE"])
attempts = int(os.environ["ATTEMPTS"])
fail_on_regression = os.environ["FAIL_ON_REGRESSION"] == "1"
regression_threshold_pct = float(os.environ["REGRESSION_THRESHOLD_PCT"])
regression_max_stddev_pct = float(os.environ["REGRESSION_MAX_STDDEV_PCT"])
verdict_min_attempts = int(os.environ["VERDICT_MIN_ATTEMPTS"])


def fmt_ns(ns: float) -> str:
    if ns < 1_000:
        return f"{ns:.1f} ns"
    if ns < 1_000_000:
        return f"{ns / 1_000:.2f} us"
    if ns < 1_000_000_000:
        return f"{ns / 1_000_000:.2f} ms"
    return f"{ns / 1_000_000_000:.2f} s"


def load_estimates(path: Path):
    """Return (point_estimate, ci_lower, ci_upper) for the median, or None."""
    try:
        data = json.loads(path.read_text())["median"]
        return (
            float(data["point_estimate"]),
            float(data["confidence_interval"]["lower_bound"]),
            float(data["confidence_interval"]["upper_bound"]),
        )
    except (OSError, KeyError, ValueError, json.JSONDecodeError):
        return None


def propagated_ci_pct(base_est, head_est):
    """Conservative bracket on (head-vs-base) ratio from saved median CIs.

    head ∈ [head_lo, head_hi], base ∈ [base_lo, base_hi]; the delta
    (head-base)/base is maximised by (head_hi - base_lo)/base_lo and
    minimised by (head_lo - base_hi)/base_hi. Wider than Criterion's
    `change/estimates.json` mean CI, but it does not require running a
    `--baseline` comparison (which conflicts with `--save-baseline`).
    """
    _, base_lo, base_hi = base_est
    _, head_lo, head_hi = head_est
    if base_lo <= 0 or base_hi <= 0:
        return None
    lo = (head_lo - base_hi) / base_hi * 100.0
    hi = (head_hi - base_lo) / base_lo * 100.0
    return (lo, hi)


def verdict(attempts_completed, mean_delta, stddev, minmax, last_ci):
    if attempts_completed < verdict_min_attempts or stddev is None or minmax is None:
        return "insufficient-attempts"
    if minmax[0] <= 0 <= minmax[1]:
        return "noise"
    if minmax[1] < 0:
        return "improvement"
    if stddev >= regression_max_stddev_pct:
        return "inconclusive-noisy"
    if minmax[0] > 0 and mean_delta >= regression_threshold_pct:
        # A confident regression also requires the last run's own propagated
        # 95% CI to sit entirely above zero. The across-attempt deltas can all
        # land positive (min..max > 0) from a small systematic skew even when a
        # single run is not statistically separable from no-change; when that
        # CI straddles zero (or is unavailable) the row stays advisory instead
        # of failing the run. This is what keeps a docs-only / no-op change
        # from tripping `--fail-on-regression` on benchmark noise.
        if last_ci is not None and last_ci[0] > 0:
            return "regression"
        return "ci-straddles-zero"
    if minmax[0] > 0:
        return "positive-under-threshold"
    return "noise"


# Discover bench_ids via attempt-1-base saved baselines.
bench_ids = sorted({
    p.parent.parent.relative_to(criterion_dir).as_posix()
    for p in criterion_dir.glob("**/attempt-1-base/estimates.json")
})

rows = []
regression_rows = []
for bench_id in bench_ids:
    deltas_pct = []
    base_medians = []
    head_medians = []
    last_ci = None
    attempts_completed = 0
    for attempt in range(1, attempts + 1):
        base_est = load_estimates(
            criterion_dir / bench_id / f"attempt-{attempt}-base" / "estimates.json"
        )
        head_est = load_estimates(
            criterion_dir / bench_id / f"attempt-{attempt}-head" / "estimates.json"
        )
        if base_est is None or head_est is None or base_est[0] == 0:
            continue
        base_med = base_est[0]
        head_med = head_est[0]
        # head-vs-base from saved medians; sign-independent of order.
        deltas_pct.append((head_med - base_med) / base_med * 100.0)
        base_medians.append(base_med)
        head_medians.append(head_med)
        attempts_completed += 1
        last_ci = propagated_ci_pct(base_est, head_est)

    if attempts_completed == 0:
        rows.append((bench_id, 0, None, None, None, None, None, None, "missing"))
        continue

    mean_delta = statistics.mean(deltas_pct)
    stddev = statistics.stdev(deltas_pct) if attempts_completed >= 2 else None
    minmax = (min(deltas_pct), max(deltas_pct)) if attempts_completed >= 2 else None
    row_verdict = verdict(attempts_completed, mean_delta, stddev, minmax, last_ci)
    if row_verdict == "regression":
        regression_rows.append(bench_id)

    rows.append(
        (
            bench_id,
            attempts_completed,
            statistics.mean(base_medians),
            statistics.mean(head_medians),
            mean_delta,
            stddev,
            minmax,
            last_ci,
            row_verdict,
        )
    )

lines = [
    "# Criterion Compare Summary",
    "",
    f"- Run: `{os.environ['RUN_ID']}`",
    f"- Base: `{os.environ['BASE_SHORT']}` (`{os.environ['BASE_SHA']}`)",
    f"- Head: `{os.environ['HEAD_SHORT']}` (`{os.environ['HEAD_SHA']}`)",
    f"- Attempts: {attempts}"
    + (" (alternating order: odd = base-first, even = head-first)" if attempts >= 2 else ""),
    f"- Verdict mode: {'fail on confident regression' if fail_on_regression else 'summary only'}",
    f"- Regression threshold: mean delta >= {regression_threshold_pct:g}% "
    f"with min..max and the last-run 95% CI both entirely above zero, "
    f"stddev < {regression_max_stddev_pct:g}%, "
    f"with >= {verdict_min_attempts} completed attempts "
    f"(delta-only rows whose 95% CI straddles zero stay advisory)",
    f"- Metadata: `{os.environ['METADATA_FILE']}`",
    f"- Criterion artifacts: `{criterion_dir}`",
    "",
]

if attempts >= 2:
    lines.extend([
        "| Benchmark | attempts | base median (mean) | head median (mean) | mean delta | stddev | min..max | last-run 95% CI | verdict |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ])
    for (
        bench_id,
        n,
        base_med,
        head_med,
        mean_delta,
        stddev,
        minmax,
        last_ci,
        row_verdict,
    ) in rows:
        if base_med is None:
            lines.append(
                f"| `{bench_id}` | 0/{attempts} | n/a | n/a | n/a | n/a | n/a | n/a | {row_verdict} |"
            )
            continue
        attempts_cell = f"{n}/{attempts}"
        base_cell = fmt_ns(base_med)
        head_cell = fmt_ns(head_med)
        delta_cell = f"{mean_delta:+.2f}%"
        stddev_cell = f"{stddev:.2f}%" if stddev is not None else "n/a"
        minmax_cell = (
            f"{minmax[0]:+.2f}%..{minmax[1]:+.2f}%" if minmax is not None else "n/a"
        )
        ci_cell = (
            f"{last_ci[0]:+.2f}%..{last_ci[1]:+.2f}%" if last_ci is not None else "n/a"
        )
        lines.append(
            f"| `{bench_id}` | {attempts_cell} | {base_cell} | {head_cell} | "
            f"{delta_cell} | {stddev_cell} | {minmax_cell} | {ci_cell} | {row_verdict} |"
        )
else:
    lines.extend([
        "| Benchmark | base median | head median | delta | 95% CI | verdict |",
        "|---|---:|---:|---:|---:|---|",
    ])
    for (
        bench_id,
        _n,
        base_med,
        head_med,
        mean_delta,
        _stddev,
        _minmax,
        last_ci,
        row_verdict,
    ) in rows:
        if base_med is None:
            lines.append(f"| `{bench_id}` | n/a | n/a | n/a | n/a | {row_verdict} |")
            continue
        base_cell = fmt_ns(base_med)
        head_cell = fmt_ns(head_med)
        delta_cell = f"{mean_delta:+.2f}%"
        ci_cell = (
            f"{last_ci[0]:+.2f}%..{last_ci[1]:+.2f}%" if last_ci is not None else "n/a"
        )
        lines.append(
            f"| `{bench_id}` | {base_cell} | {head_cell} | {delta_cell} | {ci_cell} | {row_verdict} |"
        )

if not rows:
    # Column width must match whichever table header was emitted above.
    if attempts >= 2:
        lines.append("| n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | missing |")
    else:
        lines.append("| n/a | n/a | n/a | n/a | n/a | missing |")

lines.extend(["", "## Verdict", ""])
if regression_rows:
    lines.append(
        "Confident regression rows: "
        + ", ".join(f"`{bench_id}`" for bench_id in regression_rows)
    )
elif rows:
    lines.append("No confident regressions by the configured verdict rule.")
else:
    lines.append("No benchmark rows were discovered.")
if rows:
    counts = Counter(row[-1] for row in rows)
    lines.append(
        "Row verdicts: " + ", ".join(f"{name}={count}" for name, count in sorted(counts.items()))
    )
    if attempts < verdict_min_attempts:
        lines.append(
            f"Noise: {attempts} attempt(s) is below the {verdict_min_attempts} needed to "
            "measure the across-attempt spread, so no row here is a regression or an "
            f"improvement — rerun with --attempts >= {verdict_min_attempts} (interleaved) "
            "before reading any delta as a result."
        )
    else:
        lines.append(
            "Noise: read stddev and min..max before mean delta; a row whose min..max "
            "brackets zero is noise whatever its mean, and a same-SHA control on this host "
            "at this shape is the only honest floor."
        )

summary_file.write_text("\n".join(lines) + "\n")
print(summary_file.read_text())
if fail_on_regression and regression_rows:
    sys.exit(1)
PY

if [[ -n $fanout_gate_out ]]; then
  python3 "$repo/bench/scale/rebaseline/validate_lan395_criterion.py" \
    --run-dir "$run_dir" \
    --pin "$repo/bench/scale/rebaseline/lan395-run-pin.env" \
    --output-dir "$fanout_gate_out"
  echo "Fanout gate sanitized receipt written to ${fanout_gate_out}"
fi

echo "Summary written to ${summary_file}"
echo "Logs written to ${log_dir}"
