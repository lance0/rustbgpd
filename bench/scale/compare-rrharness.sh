#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

usage() {
  cat <<'EOF'
Run the rrharness flood/churn A/B matrix between two refs with fail-closed
receipt mechanics.

Usage: bench/scale/compare-rrharness.sh [options]

  --base REF              Baseline ref (required)
  --head REF              Candidate ref (required)
  --pin FILE              Opt-in exactness: base/head must resolve to the
                          pin's commits and the base..head diff of every
                          --diff-path must hash to the pin's digest; the
                          pinned throughput gates are then applied
  --diff-path PATH        Repository-relative path hashed against --pin;
                          repeatable; required with --pin
  --max-regression PCT    Gate every rung on one uniform maximum regression
                          of PCT percent (a positive number); applies with or
                          without --pin and replaces the pinned gate set
  --core N                CPU pinned with taskset (default: 5)
  --profile               Also run the rrharness CPU profiler on every leg
                          (diagnostics only; changes the measured window, so
                          it is never part of the default timed comparison)
  --output-dir DIR        New, empty receipt directory
  --preflight-wait N      Per-cell idle wait in seconds (default: 120)
  --timeout N             Per-cell outer timeout in seconds (default: 600)
  --validate-only         Verify refs/tooling and exit before host access
  -h, --help              Show this help

The matrix is fixed: flood 256/1000 x 100k and churn 256x256/1000x1000 x
3000, each for 20 seconds, with two counterbalanced repetitions of every
shape (repetition 1 base-first, repetition 2 head-first). The driver requires
a clean invoking checkout, an identical bench/scale/rrharness tree at both
refs, the shared host lock, a performance-governor pinned CPU, load below
2.0, and no competing build/performance process before every fresh-process
cell. Both sides are built with their source workspace's release profiling
profile and `--locked` into
separate target directories and launched as prebuilt binaries. Each leg runs
in its own transient systemd user scope with MemorySwapMax=0; results.csv
carries the scope's memory.peak (cg_peak_mib), its memory.current when the
harness logs settled RSS, and memory.stat anon/file/file_mapped at that point
and teardown as trailing columns. Without
a usable user scope the driver warns and leaves those columns blank.

Profiling is off by default: neither arm receives --profile, raw/ retains only
each cell's log and empty stderr, and results.csv leaves the folded/classified
hash and sample-count columns blank. With --profile both arms receive the
trailing flag, each cell must write a nonempty folded profile, and raw/
retains the folded and classified artifacts plus folded-profiles.tar.gz.
Every leg, profiled or not, must print exactly one "profiling on|off" line
matching the request, and both freshly built binaries are probed before the
matrix so a pre-contract or miscompiled instrument is refused up front; there
is no silent unprofiled retry. The profiling mode is recorded in manifest.json,
execution.tsv, results.csv, and COMPLETED.

Without --pin or --max-regression the receipt is advisory: comparison.csv
(per cell) and summary.csv (per rung) report head-vs-base throughput with no
pass/fail gate. With --pin the receipt is marked complete only if every
pinned throughput gate passes. With --max-regression the receipt is marked
complete only if every rung holds its regression within PCT percent; when
--pin and --max-regression are both given the uniform regression gate is the
one applied and the receipt says so.
EOF
}

readonly load_one_max=2.0
readonly required_governor=performance

base_ref=
head_ref=
pin_path=
max_regression=
diff_paths=()
core=5
profiling=off
output_dir=
preflight_wait_seconds=120
cell_timeout_seconds=600
validate_only=0

while (($#)); do
  case "$1" in
    --base) base_ref=${2:?--base requires a ref}; shift 2 ;;
    --head) head_ref=${2:?--head requires a ref}; shift 2 ;;
    --pin) pin_path=${2:?--pin requires a path}; shift 2 ;;
    --diff-path) diff_paths+=("${2:?--diff-path requires a path}"); shift 2 ;;
    --max-regression)
      max_regression=${2:?--max-regression requires a value}
      shift 2
      ;;
    --core) core=${2:?--core requires a value}; shift 2 ;;
    --profile) profiling=on; shift ;;
    --output-dir) output_dir=${2:?--output-dir requires a path}; shift 2 ;;
    --preflight-wait)
      preflight_wait_seconds=${2:?--preflight-wait requires a value}
      shift 2
      ;;
    --timeout) cell_timeout_seconds=${2:?--timeout requires a value}; shift 2 ;;
    --validate-only) validate_only=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n $base_ref ]] || { printf '%s is required\n' --base >&2; exit 2; }
[[ -n $head_ref ]] || { printf '%s is required\n' --head >&2; exit 2; }
[[ $core =~ ^[0-9]+$ ]] || { printf '%s must be a nonnegative integer\n' --core >&2; exit 2; }
for value_name in preflight_wait_seconds cell_timeout_seconds; do
  value=${!value_name}
  [[ $value =~ ^[1-9][0-9]*$ ]] || {
    printf '%s must be a positive integer\n' "$value_name" >&2
    exit 2
  }
done
if [[ -n $max_regression ]]; then
  [[ $max_regression =~ ^[0-9]+(\.[0-9]+)?$ && $max_regression =~ [1-9] ]] || {
    printf '%s must be a positive percentage\n' --max-regression >&2
    exit 2
  }
fi
if [[ -n $pin_path ]]; then
  ((${#diff_paths[@]})) || { printf '%s requires at least one --diff-path\n' --pin >&2; exit 2; }
elif ((${#diff_paths[@]})); then
  printf '%s requires --pin\n' --diff-path >&2
  exit 2
fi
for diff_path in "${diff_paths[@]}"; do
  [[ $diff_path != /* && "/${diff_path}/" != *"/../"* && "/${diff_path}/" != *"/./"* ]] || {
    printf 'diff path must be repository-relative: %s\n' "$diff_path" >&2
    exit 2
  }
done

for command_name in \
  awk cargo cmp cp date diff dirname find flock git gzip mkdir mktemp ps python3 \
  hostname realpath rg rm rustc sed sha256sum sort tail tar taskset timeout \
  touch tr uname wc xargs; do
  command -v "$command_name" >/dev/null 2>&1 || {
    printf 'required command not found: %s\n' "$command_name" >&2
    exit 1
  }
done

repo_root=$(git rev-parse --show-toplevel)
invoking_head=$(git -C "$repo_root" rev-parse --verify HEAD)
[[ -z $(git -C "$repo_root" status --porcelain --untracked-files=normal) ]] || {
  printf 'invoking checkout must be clean; uncommitted inputs are not measurable\n' >&2
  exit 1
}

canonical_driver="$repo_root/bench/scale/compare-rrharness.sh"
canonical_criterion_driver="$repo_root/bench/compare-criterion.sh"
canonical_parser="$repo_root/bench/scale/rebaseline/parse_rrharness.py"
canonical_classifier="$repo_root/bench/scale/rebaseline/classify_cpu.py"
canonical_criterion_validator="$repo_root/bench/scale/rebaseline/validate_lan395_criterion.py"
driver_path=$0
[[ $driver_path == */* ]] || driver_path=$(command -v -- "$driver_path")
actual_driver=$(realpath "$driver_path")
[[ $actual_driver == "$(realpath "$canonical_driver")" ]] || {
  printf 'driver must run from the canonical repository path: %s\n' "$canonical_driver" >&2
  exit 2
}
measurement_sources=(
  "$canonical_driver" "$canonical_criterion_driver" "$canonical_parser"
  "$canonical_classifier" "$canonical_criterion_validator"
)
if [[ -n $pin_path ]]; then
  pin_path=$(realpath -- "$pin_path")
  measurement_sources+=("$pin_path")
fi
for source in "${measurement_sources[@]}"; do
  [[ -f $source && ! -L $source ]] || {
    printf 'measurement source missing or not regular: %s\n' "$source" >&2
    exit 2
  }
done

pin_value() {
  local key=$1
  awk -F= -v key="$key" '$1 == key { count += 1; value = substr($0, length(key) + 2) }
    END { if (count != 1 || value == "") exit 1; print value }' "$pin_path"
}
pin_base_commit=
pin_head_commit=
pin_diff_sha256=
pin_tooling_commit=
if [[ -n $pin_path ]]; then
  [[ $(wc -l <"$pin_path") -eq 5 ]] || {
    printf 'run pin must contain exactly five canonical rows\n' >&2
    exit 2
  }
  [[ $(pin_value schema) == rustbgpd.lan395-run-pin.v1 ]] || {
    printf 'run pin schema is not rustbgpd.lan395-run-pin.v1\n' >&2
    exit 2
  }
  pin_base_commit=$(pin_value base_commit)
  pin_head_commit=$(pin_value head_commit)
  pin_diff_sha256=$(pin_value production_diff_sha256)
  pin_tooling_commit=$(pin_value tooling_commit)
fi

base_commit=$(git -C "$repo_root" rev-parse --verify "${base_ref}^{commit}") || {
  printf 'baseline ref does not resolve: %s\n' "$base_ref" >&2
  exit 2
}
head_commit=$(git -C "$repo_root" rev-parse --verify "${head_ref}^{commit}") || {
  printf 'candidate ref does not resolve: %s\n' "$head_ref" >&2
  exit 2
}
[[ $base_commit != "$head_commit" ]] || {
  printf 'baseline and candidate resolve to the same commit\n' >&2
  exit 2
}

normalized_diff() {
  LC_ALL=C git -C "$repo_root" -c diff.algorithm=myers --no-pager diff \
    --no-ext-diff --no-textconv --no-color --abbrev=8 \
    --src-prefix=a/ --dst-prefix=b/ --indent-heuristic \
    "$base_commit..$head_commit" -- "$@"
}

production_diff_sha256=
if [[ -n $pin_path ]]; then
  [[ $base_commit == "$pin_base_commit" ]] || {
    printf 'baseline drift: pin expects %s, got %s\n' "$pin_base_commit" "$base_commit" >&2
    exit 2
  }
  [[ $head_commit == "$pin_head_commit" ]] || {
    printf 'candidate drift: pin expects %s, got %s\n' "$pin_head_commit" "$head_commit" >&2
    exit 2
  }
  git -C "$repo_root" merge-base --is-ancestor "$base_commit" "$head_commit" || {
    printf 'baseline is not an ancestor of candidate\n' >&2
    exit 2
  }
  production_diff_sha256=$(normalized_diff "${diff_paths[@]}" | sha256sum | awk '{print $1}')
  [[ $production_diff_sha256 == "$pin_diff_sha256" ]] || {
    printf 'production diff drift: pin expects %s, got %s\n' \
      "$pin_diff_sha256" "$production_diff_sha256" >&2
    exit 2
  }
fi

mapfile -t changed_files < <(git -C "$repo_root" diff --name-only "$base_commit..$head_commit")

git -C "$repo_root" diff --quiet "$base_commit..$head_commit" -- \
  bench/scale/rrharness || {
  printf 'rrharness source or manifest differs between base and candidate; the instrument must be identical\n' >&2
  exit 2
}

if ((validate_only)); then
  if [[ -n $pin_path ]]; then
    printf 'validated pinned refs and tooling: pin=%s base=%s head=%s diff=%s\n' \
      "$pin_path" "$base_commit" "$head_commit" "$production_diff_sha256"
  else
    printf 'validated refs and tooling: base=%s head=%s changed_files=%s\n' \
      "$base_commit" "$head_commit" "${#changed_files[@]}"
  fi
  exit 0
fi
if [[ -n $pin_path ]]; then
  git -C "$repo_root" diff --quiet "$base_commit..$head_commit" -- \
    Cargo.toml Cargo.lock .cargo rust-toolchain rust-toolchain.toml \
    ':(glob)**/Cargo.toml' ':(glob)**/Cargo.lock' ':(glob)**/build.rs' \
    ':(glob)**/.cargo/config' ':(glob)**/.cargo/config.toml' || {
    printf 'Cargo, toolchain, build-script, or configuration input drifted under --pin\n' >&2
    exit 2
  }
fi

taskset -c "$core" true >/dev/null 2>&1 || {
  printf 'selected CPU cannot be used by taskset: %s\n' "$core" >&2
  exit 1
}
governor_path="/sys/devices/system/cpu/cpu${core}/cpufreq/scaling_governor"
[[ -r $governor_path ]] || {
  printf 'selected CPU governor is unavailable: %s\n' "$governor_path" >&2
  exit 1
}
[[ $(tr -d '\n' <"$governor_path") == "$required_governor" ]] || {
  printf 'cpu%s must use the %s governor\n' "$core" "$required_governor" >&2
  exit 75
}

# Each leg runs in its own transient systemd user scope with swap fenced, so
# the scope's memory.peak is the leg's whole high-water mark; swapped pages
# would otherwise hide from it. Without a usable user manager the matrix still
# runs, loudly, with blank cgroup columns and memory_scope=none in the manifest.
memory_scope=(systemd-run --user --scope --quiet -p MemorySwapMax=0 --)
memory_scope_mode=systemd-user-scope-swap-max-0
launch_mode=systemd-user-scope-watcher-then-prebuilt-binary-with-taskset
# shellcheck disable=SC2016 # Expanded by the scoped shell, not here.
if ! "${memory_scope[@]}" sh -c 'cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
  test -r "$cg/memory.peak" && test "$(cat "$cg/memory.swap.max")" = 0' >/dev/null 2>&1; then
  printf 'WARNING: no systemd user scope with a readable memory.peak and memory.swap.max=0;\n' >&2
  printf 'WARNING: cgroup memory columns will be blank in this receipt\n' >&2
  memory_scope=()
  memory_scope_mode=none
  launch_mode=direct-prebuilt-binary-with-taskset
fi
# Runs inside the leg's scope: start the leg, read memory.current once the
# harness logs its settled RSS line (rss_converged_mib / rss_primed_mib), then
# record memory.peak before the scope goes away. The watcher shell's few MiB
# are charged to the scope identically on both sides.
# shellcheck disable=SC2016 # Expanded by the scoped shell, not here.
scoped_leg='cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
out=$1 log=$2
shift 2
stat_rows() {
  awk -v phase="$1" '\''$1 == "anon" || $1 == "file" || $1 == "file_mapped" {
    if (NF != 2 || $2 !~ /^[0-9]+$/ || seen[$1]++) exit 1
    value[$1] = $2
    count++
  } END {
    if (count != 3) exit 1
    print "cg_" phase "_anon_bytes " value["anon"]
    print "cg_" phase "_file_bytes " value["file"]
    print "cg_" phase "_file_mapped_bytes " value["file_mapped"]
  }'\'' "$cg/memory.stat"
}
"$@" >"$log" &
leg=$!
settled=
settled_stat=
stat_error=0
while kill -0 "$leg" 2>/dev/null; do
  if [ -z "$settled" ] && grep -Eq "^rss_(converged|primed)_mib " "$log"; then
    settled=$(cat "$cg/memory.current")
    settled_stat=$(stat_rows settled) || stat_error=1
  fi
  sleep 0.1
done
rc=0
wait "$leg" || rc=$?
teardown_stat=$(stat_rows teardown) || stat_error=1
if [ "$stat_error" -ne 0 ]; then exit 1; fi
printf "cg_peak_bytes %s\ncg_settled_current_bytes %s\ncg_swap_max %s\n" \
  "$(cat "$cg/memory.peak")" "$settled" "$(cat "$cg/memory.swap.max")" >"$out"
printf "%s\n%s\n" "$settled_stat" "$teardown_stat" >>"$out"
exit "$rc"'

if [[ -n ${RUSTBGPD_HOST_LOCK+x} ]]; then
  host_lock=$RUSTBGPD_HOST_LOCK
  host_lock_source=environment-override
else
  host_lock="${HOME}/.local/state/rustbgpd-host.lock"
  host_lock_source=default-user-state
fi
host_lock_sha256=$(printf '%s' "$host_lock" | sha256sum | awk '{print $1}')
mkdir -p "$(dirname "$host_lock")"
touch "$host_lock"
# shellcheck disable=SC1083 # Bash dynamic file descriptor syntax is intentional.
exec {host_lock_fd}>"$host_lock"
if ! flock -n "$host_lock_fd"; then
  printf 'shared performance host is busy; no build or cell was started\n' >&2
  exit 75
fi

if [[ -z $output_dir ]]; then
  output_dir="$repo_root/target/rrharness-compare/$(date -u +%Y%m%dT%H%M%SZ)"
fi
if [[ -e $output_dir ]]; then
  [[ -d $output_dir ]] || { printf 'output path is not a directory\n' >&2; exit 2; }
  [[ -z $(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit) ]] || {
    printf 'output directory must be empty: %s\n' "$output_dir" >&2
    exit 2
  }
else
  mkdir -p "$output_dir"
fi
output_dir=$(realpath "$output_dir")
raw_dir="$output_dir/raw"
build_log_dir="$output_dir/build-logs"
source_dir="$output_dir/measurement-sources"
rows_dir="$output_dir/rows"
mkdir "$raw_dir" "$build_log_dir" "$source_dir" "$rows_dir"

cp "$canonical_driver" "$source_dir/compare-rrharness.sh"
cp "$canonical_criterion_driver" "$source_dir/compare-criterion.sh"
cp "$canonical_parser" "$source_dir/parse_rrharness.py"
cp "$canonical_classifier" "$source_dir/classify_cpu.py"
cp "$canonical_criterion_validator" "$source_dir/validate_lan395_criterion.py"
expected_measurement_sources=(
  classify_cpu.py
  compare-criterion.sh
  compare-rrharness.sh
  compile-inputs.sha256
  parse_rrharness.py
  validate_lan395_criterion.py
)
pin_sha256=
if [[ -n $pin_path ]]; then
  cp "$pin_path" "$source_dir/run-pin.env"
  pin_sha256=$(sha256sum "$source_dir/run-pin.env" | awk '{print $1}')
  normalized_diff "${diff_paths[@]}" >"$source_dir/production.patch"
  printf '%s  %s\n' "$production_diff_sha256" production.patch \
    >"$source_dir/production-diff.sha256"
  (
    cd "$source_dir"
    sha256sum --check production-diff.sha256 >/dev/null
  )
  expected_measurement_sources+=(production-diff.sha256 production.patch run-pin.env)
fi
printf '%s\n' "${changed_files[@]}" >"$output_dir/changed-files.txt"

default_tmp='/'"tmp"
scratch_root=${TMPDIR:-$default_tmp}
scratch=$(mktemp -d "$scratch_root/rustbgpd-rrharness.XXXXXX")
base_tree="$scratch/base"
head_tree="$scratch/head"
base_target="$scratch/target-base"
head_target="$scratch/target-head"
cleanup() {
  git -C "$repo_root" worktree remove --force "$base_tree" >/dev/null 2>&1 || true
  git -C "$repo_root" worktree remove --force "$head_tree" >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT INT TERM

git -C "$repo_root" worktree add --detach "$base_tree" "$base_commit" >/dev/null
git -C "$repo_root" worktree add --detach "$head_tree" "$head_commit" >/dev/null
mkdir "$base_target" "$head_target"

# Record every compile input that exists on either side. The rrharness tree is
# already required to be identical; root and bench/scale lockfiles may differ
# between refs (that is part of what a candidate changes) and are retained per
# side so the receipt says exactly what each binary was built from.
compile_input_manifest="$source_dir/compile-inputs.sha256"
: >"$compile_input_manifest"
for tracked_path in \
  Cargo.toml Cargo.lock bench/scale/Cargo.toml bench/scale/Cargo.lock \
  bench/scale/rrharness/Cargo.toml bench/scale/rrharness/Cargo.lock \
  bench/scale/rrharness/src/main.rs; do
  for side in base head; do
    tree_var="${side}_tree"
    file="${!tree_var}/$tracked_path"
    [[ -f $file ]] || continue
    printf '%s  %s/%s\n' "$(sha256sum "$file" | awk '{print $1}')" \
      "$side" "$tracked_path" >>"$compile_input_manifest"
  done
done

run_utc_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)

build_variant() {
  local variant=$1 tree=$2 target=$3 profile=$4
  local log="$build_log_dir/${variant}.log"
  local rustflags="${RUSTFLAGS:-}"
  local use_encoded=0 encoded_rustflags=
  local sep=$'\x1f'
  if [[ ${profiling:-off} == on ]]; then
    if [[ ${CARGO_ENCODED_RUSTFLAGS+x} == x ]]; then
      use_encoded=1
      encoded_rustflags="${CARGO_ENCODED_RUSTFLAGS:+${CARGO_ENCODED_RUSTFLAGS}${sep}}-C${sep}force-frame-pointers=yes"
    else
      rustflags="${rustflags:+${rustflags} }-C force-frame-pointers=yes"
    fi
  fi
  {
    printf 'utc_start=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'variant=%s\n' "$variant"
    printf 'commit=%s\n' "$(git -C "$tree" rev-parse HEAD)"
    if [[ $use_encoded -eq 1 ]]; then
      printf 'cargo_encoded_rustflags=%s\n' "${encoded_rustflags//$sep/ }"
    elif [[ -n $rustflags ]]; then
      printf 'rustflags=%s\n' "$rustflags"
    fi
    printf 'command=cargo build --profile %s --locked --jobs 1 --manifest-path bench/scale/rrharness/Cargo.toml\n' "$profile"
  } >"$log"
  (
    cd "$tree"
    if [[ $use_encoded -eq 1 ]]; then
      CARGO_ENCODED_RUSTFLAGS="$encoded_rustflags" CARGO_TARGET_DIR="$target" cargo build --profile "$profile" --locked --jobs 1 \
        --manifest-path bench/scale/rrharness/Cargo.toml
    elif [[ -n $rustflags ]]; then
      RUSTFLAGS="$rustflags" CARGO_TARGET_DIR="$target" cargo build --profile "$profile" --locked --jobs 1 \
        --manifest-path bench/scale/rrharness/Cargo.toml
    else
      CARGO_TARGET_DIR="$target" cargo build --profile "$profile" --locked --jobs 1 \
        --manifest-path bench/scale/rrharness/Cargo.toml
    fi
  ) >>"$log" 2>&1
  printf 'utc_finish=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$log"
}

base_profile=scale
head_profile=scale
[[ ! -f $base_tree/bench/scale/Cargo.toml ]] || base_profile=release
[[ ! -f $head_tree/bench/scale/Cargo.toml ]] || head_profile=release
build_variant base "$base_tree" "$base_target" "$base_profile"
build_variant head "$head_tree" "$head_target" "$head_profile"
base_binary="$base_target/$base_profile/rrharness"
head_binary="$head_target/$head_profile/rrharness"
[[ -x $base_binary && -x $head_binary ]] || {
  printf 'expected one direct rrharness executable per target directory\n' >&2
  exit 1
}
base_binary_sha256=$(sha256sum "$base_binary" | awk '{print $1}')
head_binary_sha256=$(sha256sum "$head_binary" | awk '{print $1}')

# Cargo may print absolute package paths. Retain the logs only after replacing
# every private or ephemeral prefix with a stable logical marker.
for log in "$build_log_dir"/*.log; do
  sed -i \
    -e "s#${base_tree}#<base-tree>#g" \
    -e "s#${head_tree}#<head-tree>#g" \
    -e "s#${scratch}#<scratch>#g" \
    -e "s#${repo_root}#<invoking-tree>#g" \
    -e "s#${HOME}#<home>#g" \
    "$log"
done

results="$output_dir/results.csv"
comparison="$output_dir/comparison.csv"
summary="$output_dir/summary.csv"
preflight="$output_dir/preflight.tsv"
execution="$output_dir/execution.tsv"
printf '%s\n' \
  'variant,commit,mode,clients,candidates,prefixes,seconds,repetition,pair_order,run_position,rate_name,rate,rss_established_mib,rss_converged_mib,rss_end_mib,setup_s,window_s,work_units,mgr_cpu_s,mgr_busy_frac,folded_sha256,classified_sha256,total_samples,cg_peak_mib,cg_settled_current_mib,cg_settled_anon_mib,cg_settled_file_mib,cg_settled_file_mapped_mib,cg_teardown_anon_mib,cg_teardown_file_mib,cg_teardown_file_mapped_mib,profiling' \
  >"$results"
printf 'cell\tattempt\tutc\tload_1m\tload_max\tgovernor\tcompeting_count\tcompeting_names\tstatus\n' \
  >"$preflight"
printf 'cell\tvariant\tcommit\trepetition\tpair_order\trun_position\tprofiling\targv\n' >"$execution"

# A freshly built rrharness must implement the profiling contract before any
# cell starts: exactly one "profiling on|off" line matching the requested mode,
# and a folded profile only under --profile. Probing both binaries here turns a
# mismatched or pre-contract instrument into an immediate refusal instead of a
# silently different matrix or a mid-run abort.
verify_profile_contract() {
  local side=$1 binary=$2
  local probe="$scratch/profile-probe-$side" log="$scratch/profile-probe-$side.log"
  local -a probe_args=(flood 1 1 1 "$probe")
  local rc=0 observed=
  [[ $profiling == off ]] || probe_args+=(--profile)
  timeout --signal=TERM --kill-after=10s 120s taskset -c "$core" \
    "$binary" "${probe_args[@]}" >"$log" 2>&1 || rc=$?
  if ((rc != 0)); then
    printf 'rrharness %s binary failed the capability probe (exit %s):\n' "$side" "$rc" >&2
    tail -n 20 "$log" >&2
    exit 1
  fi
  observed=$(awk '
    $0 == "profiling on" { count += 1; mode = "on" }
    $0 == "profiling off" { count += 1; mode = "off" }
    END {
      if (count > 1) exit 2
      if (count == 1) print mode
    }
  ' "$log") || observed=duplicate
  if [[ $observed != "$profiling" ]]; then
    printf 'rrharness %s binary reported profiling "%s", expected "%s"; refusing an unsupported instrument\n' \
      "$side" "$observed" "$profiling" >&2
    exit 1
  fi
  if [[ $profiling == on ]]; then
    [[ -s "$probe.folded" ]] || {
      printf 'rrharness %s binary did not write a folded profile under --profile\n' "$side" >&2
      exit 1
    }
  else
    [[ ! -e "$probe.folded" && ! -L "$probe.folded" ]] || {
      printf 'rrharness %s binary sampled without --profile\n' "$side" >&2
      exit 1
    }
  fi
  rm -f -- "$probe" "$probe.folded"
}
verify_profile_contract base "$base_binary"
verify_profile_contract head "$head_binary"

competing_process_names() {
  ps -eo comm=,args= --no-headers | awk '
    $1 == "cargo" || $1 == "rustc" || $1 == "rustdoc" ||
    $1 ~ /^rrharness($|-)/ || $1 ~ /^route_paging($|-)/ ||
    $1 == "perf" || $1 ~ /^bgperf2($|-)/ ||
    $0 ~ /compare-route-paging[.]sh/ || $0 ~ /reloadstall\/run-receipt[.]sh/ {
      print $1
    }
  ' | LC_ALL=C sort -u
}

preflight_cell() {
  local cell=$1 attempt=0 deadline=$((SECONDS + preflight_wait_seconds))
  local utc load governor names count status
  while true; do
    ((attempt += 1))
    utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    load=$(awk '{print $1}' /proc/loadavg)
    governor=$(tr -d '\n' <"$governor_path")
    names=$(competing_process_names)
    if [[ -n $names ]]; then
      count=$(wc -l <<<"$names")
      names=$(tr '\n' ',' <<<"$names" | sed 's/,$//')
    else
      count=0
      names=none
    fi
    status=pass
    if ! awk -v value="$load" -v maximum="$load_one_max" \
      'BEGIN { exit !(value + 0 < maximum + 0) }'; then
      status=wait-load
    elif [[ $governor != "$required_governor" ]]; then
      status=wait-governor
    elif ((count != 0)); then
      status=wait-processes
    fi
    if [[ $status != pass && $SECONDS -ge $deadline ]]; then
      status=${status/wait-/timeout-}
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$cell" "$attempt" "$utc" "$load" "$load_one_max" "$governor" \
      "$count" "$names" "$status" >>"$preflight"
    [[ $status == pass ]] && return 0
    [[ $status == timeout-* ]] && {
      printf 'preflight timed out for %s: %s\n' "$cell" "$status" >&2
      return 75
    }
    sleep 1
  done
}

run_cell() {
  local variant=$1 mode=$2 clients=$3 candidates=$4 prefixes=$5 seconds=$6
  local repetition=$7 pair_order=$8 run_position=$9
  local commit binary
  case "$variant" in
    base) commit=$base_commit; binary=$base_binary ;;
    head) commit=$head_commit; binary=$head_binary ;;
    *) printf 'unknown variant: %s\n' "$variant" >&2; exit 2 ;;
  esac
  local cell="${mode}-${clients}-${candidates}-${prefixes}-rep${repetition}-${variant}"
  local out_prefix="$raw_dir/$cell"
  local log="$out_prefix.log" stderr="$out_prefix.stderr"
  local folded="$out_prefix.folded" classified="$out_prefix.cpu.tsv"
  local row="$rows_dir/$cell.csv" observed_profile logical_argv_suffix=
  local -a rr_args profile_flag=() profile_parse_args=()
  if [[ $profiling == on ]]; then
    profile_flag=(--profile)
    logical_argv_suffix=' --profile'
  else
    logical_argv_suffix=
  fi
  if [[ $mode == flood ]]; then
    rr_args=(flood "$clients" "$prefixes" "$seconds" "$out_prefix" "${profile_flag[@]}")
    logical_argv="rrharness flood $clients $prefixes $seconds raw/$cell$logical_argv_suffix"
  else
    rr_args=(churn "$clients" "$candidates" "$prefixes" "$seconds" "$out_prefix" "${profile_flag[@]}")
    logical_argv="rrharness churn $clients $candidates $prefixes $seconds raw/$cell$logical_argv_suffix"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$cell" "$variant" "$commit" "$repetition" "$pair_order" "$run_position" \
    "$profiling" "$logical_argv" >>"$execution"
  preflight_cell "$cell"
  local -a leg=(timeout --signal=TERM --kill-after=30s "${cell_timeout_seconds}s"
    taskset -c "$core" "$binary" "${rr_args[@]}")
  local -a cgroup_args=()
  if ((${#memory_scope[@]})); then
    local cgroup_file="$scratch/$cell.cgroup"
    "${memory_scope[@]}" bash -c "$scoped_leg" scoped-leg "$cgroup_file" "$log" \
      "${leg[@]}" 2>"$stderr"
    cgroup_args=(--cgroup "$cgroup_file")
  else
    "${leg[@]}" >"$log" 2>"$stderr"
  fi
  [[ ! -s $stderr ]] || {
    printf 'rrharness emitted stderr for %s\n' "$cell" >&2
    exit 1
  }
  observed_profile=$(awk '
    $0 == "profiling on" { count += 1; mode = "on" }
    $0 == "profiling off" { count += 1; mode = "off" }
    END {
      if (count > 1) exit 2
      if (count == 1) print mode
    }
  ' "$log") || {
    printf 'rrharness printed more than one profiling mode line for %s\n' "$cell" >&2
    exit 1
  }
  if [[ $profiling == on ]]; then
    [[ $observed_profile == on ]] || {
      printf 'rrharness did not report "profiling on" for %s; refusing a silently unprofiled cell\n' \
        "$cell" >&2
      exit 1
    }
    [[ -s $folded ]] || {
      printf 'rrharness omitted folded profile for profiled cell %s\n' "$cell" >&2
      exit 1
    }
    python3 "$source_dir/classify_cpu.py" "$folded" --output "$classified"
    python3 "$source_dir/classify_cpu.py" "$folded" --check "$classified"
    profile_parse_args=(--folded "$folded" --classified "$classified")
  else
    [[ $observed_profile == off ]] || {
      printf 'rrharness did not report "profiling off" for %s; the binary does not implement the unprofiled default\n' \
        "$cell" >&2
      exit 1
    }
    [[ ! -e $folded && ! -L $folded ]] || {
      printf 'rrharness wrote profiler output for unprofiled cell %s\n' "$cell" >&2
      exit 1
    }
    profile_parse_args=()
  fi
  python3 "$source_dir/parse_rrharness.py" parse \
    --mode "$mode" --variant "$variant" --commit "$commit" \
    --repetition "$repetition" --pair-order "$pair_order" \
    --run-position "$run_position" --log "$log" \
    --output "$row" "${profile_parse_args[@]}" "${cgroup_args[@]}"
  [[ $(wc -l <"$row") -eq 2 ]] || {
    printf 'cell parser did not emit exactly one row: %s\n' "$cell" >&2
    exit 1
  }
  tail -n 1 "$row" >>"$results"
}

run_pair() {
  local mode=$1 clients=$2 candidates=$3 prefixes=$4 seconds=$5 repetition=$6
  if ((repetition == 1)); then
    run_cell base "$mode" "$clients" "$candidates" "$prefixes" "$seconds" \
      "$repetition" base-first first
    run_cell head "$mode" "$clients" "$candidates" "$prefixes" "$seconds" \
      "$repetition" base-first second
  else
    run_cell head "$mode" "$clients" "$candidates" "$prefixes" "$seconds" \
      "$repetition" head-first first
    run_cell base "$mode" "$clients" "$candidates" "$prefixes" "$seconds" \
      "$repetition" head-first second
  fi
}

for repetition in 1 2; do
  run_pair flood 256 0 100000 20 "$repetition"
done
for repetition in 1 2; do
  run_pair flood 1000 0 100000 20 "$repetition"
done
for repetition in 1 2; do
  run_pair churn 256 256 3000 20 "$repetition"
done
for repetition in 1 2; do
  run_pair churn 1000 1000 3000 20 "$repetition"
done

gate_args=()
[[ -n $pin_path || -n $max_regression ]] || gate_args=(--no-gates)
[[ -z $max_regression ]] || gate_args+=(--max-regression "$max_regression")
python3 "$source_dir/parse_rrharness.py" compare \
  --input "$results" --raw-dir "$raw_dir" --output "$comparison" \
  --summary "$summary" "${gate_args[@]}"

if [[ $profiling == on ]]; then
  folded_members="$scratch/folded-members.txt"
  (
    cd "$output_dir"
    find raw -type f -name '*.folded' | LC_ALL=C sort >"$folded_members"
    while IFS= read -r member; do
      [[ $member != /* && $member != *'..'* ]] || {
        printf 'unsafe folded archive member: %s\n' "$member" >&2
        exit 1
      }
      [[ -f $member && ! -L $member ]] || {
        printf 'folded archive member is not a regular file: %s\n' "$member" >&2
        exit 1
      }
    done <"$folded_members"
    tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 \
        --numeric-owner -T "$folded_members" -cf - \
      | gzip -n >folded-profiles.tar.gz
    tar -tzf folded-profiles.tar.gz | LC_ALL=C sort >folded-archive-members.txt
    diff -u "$folded_members" folded-archive-members.txt
  )
fi

run_utc_finish=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cpu_model=$(awk -F: '/^model name/ { sub(/^[[:space:]]+/, "", $2); print $2; exit }' /proc/cpuinfo)
if [[ -n $max_regression ]]; then
  receipt_status=regression-gate-passed
  receipt_gates=max-regression
elif [[ -n $pin_path ]]; then
  receipt_status=all-throughput-gates-passed
  receipt_gates=pinned
else
  receipt_status=advisory-no-gates
  receipt_gates=none
fi
RRH_PIN_PATH_SHA256="$pin_sha256" \
RRH_PIN_BASE="$pin_base_commit" RRH_PIN_HEAD="$pin_head_commit" \
RRH_PIN_DIFF="$pin_diff_sha256" RRH_PIN_TOOLING="$pin_tooling_commit" \
RRH_DIFF_PATHS="$(printf '%s\n' "${diff_paths[@]}")" \
RRH_CHANGED_FILES="$output_dir/changed-files.txt" \
RRH_STATUS="$receipt_status" RRH_GATES="$receipt_gates" \
python3 - "$output_dir/manifest.json" <<PY
import json
import os
from pathlib import Path

env = os.environ
pin = None
if env["RRH_PIN_PATH_SHA256"]:
    pin = {
        "base_commit": env["RRH_PIN_BASE"],
        "diff_paths": env["RRH_DIFF_PATHS"].split("\n"),
        "head_commit": env["RRH_PIN_HEAD"],
        "pin_sha256": env["RRH_PIN_PATH_SHA256"],
        "production_diff_sha256": env["RRH_PIN_DIFF"],
        "tooling_commit": env["RRH_PIN_TOOLING"],
    }
changed_files = Path(env["RRH_CHANGED_FILES"]).read_text(encoding="utf-8").split("\n")
manifest = {
    "schema": "rustbgpd.rrharness-comparison.v1",
    "status": env["RRH_STATUS"],
    "gates": env["RRH_GATES"],
    "run_utc_start": "$run_utc_start",
    "run_utc_finish": "$run_utc_finish",
    "invoking_commit": "$invoking_head",
    "pin": pin,
    "base_commit": "$base_commit",
    "head_commit": "$head_commit",
    "base_tree": "$(git -C "$repo_root" rev-parse "${base_commit}^{tree}")",
    "head_tree": "$(git -C "$repo_root" rev-parse "${head_commit}^{tree}")",
    "changed_files": [path for path in changed_files if path],
    "base_binary_sha256": "$base_binary_sha256",
    "head_binary_sha256": "$head_binary_sha256",
    "driver_sha256": "$(sha256sum "$source_dir/compare-rrharness.sh" | awk '{print $1}')",
    "criterion_driver_sha256": "$(sha256sum "$source_dir/compare-criterion.sh" | awk '{print $1}')",
    "parser_sha256": "$(sha256sum "$source_dir/parse_rrharness.py" | awk '{print $1}')",
    "classifier_sha256": "$(sha256sum "$source_dir/classify_cpu.py" | awk '{print $1}')",
    "criterion_validator_sha256": "$(sha256sum "$source_dir/validate_lan395_criterion.py" | awk '{print $1}')",
    "compile_inputs_sha256": "$(sha256sum "$compile_input_manifest" | awk '{print $1}')",
    "host_lock_source": "$host_lock_source",
    "host_lock_path_sha256": "$host_lock_sha256",
    "cpu_core": $core,
    "cpu_governor": "$required_governor",
    "cpu_model": "$cpu_model",
    "load_one_max": $load_one_max,
    "cell_timeout_seconds": $cell_timeout_seconds,
    "cell_count": 16,
    "repetitions": 2,
    "counterbalance": ["repetition-1-base-first", "repetition-2-head-first"],
    "build": "cargo build --profile <source-workspace-profile> --locked --jobs 1 --manifest-path bench/scale/rrharness/Cargo.toml",
    "launch": "$launch_mode",
    "memory_scope": "$memory_scope_mode",
    "profiling": "$profiling",
    "rustc": "$(rustc --version)",
    "cargo": "$(cargo --version)",
    "kernel": "$(uname -sr)",
}
Path("$output_dir/manifest.json").write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
PY

rm -rf "$rows_dir"

# Reconcile the row-level folded/classified hashes once more immediately
# before the immutable checksum envelope. This closes the post-parse window:
# later raw-file drift cannot be blessed by a new top-level checksum while
# results.csv still names the earlier bytes.
final_comparison="$scratch/final-comparison.csv"
final_summary="$scratch/final-summary.csv"
python3 "$source_dir/parse_rrharness.py" compare \
  --input "$results" --raw-dir "$raw_dir" --output "$final_comparison" \
  --summary "$final_summary" "${gate_args[@]}" >/dev/null
cmp --silent "$comparison" "$final_comparison" || {
  printf 'final comparison differs from the gated matrix\n' >&2
  exit 1
}
cmp --silent "$summary" "$final_summary" || {
  printf 'final summary differs from the gated matrix\n' >&2
  exit 1
}

# Retained Python tooling is executed with bytecode writes disabled. Require
# the complete reviewed source inventory here, after the last parser process,
# so ignored caches, sidecars, symlinks, or other generated files cannot enter
# the checksum envelope after review.
mapfile -t sorted_expected_sources < <(printf '%s\n' "${expected_measurement_sources[@]}" | LC_ALL=C sort)
mapfile -d '' -t actual_measurement_sources < <(
  find "$source_dir" -mindepth 1 -maxdepth 1 -printf '%f\0' | LC_ALL=C sort -z
)
[[ ${#actual_measurement_sources[@]} -eq ${#sorted_expected_sources[@]} ]] || {
  printf 'measurement-source inventory differs from the reviewed exact set\n' >&2
  exit 1
}
for source_index in "${!sorted_expected_sources[@]}"; do
  [[ ${actual_measurement_sources[$source_index]} == "${sorted_expected_sources[$source_index]}" ]] || {
    printf 'measurement-source inventory differs from the reviewed exact set\n' >&2
    exit 1
  }
done
for source in "$source_dir"/*; do
  [[ -f $source && ! -L $source ]] || {
    printf 'measurement source is not a regular non-symlink file: %s\n' "$source" >&2
    exit 1
  }
done

# Scan every retained file, including ignored and binary measurement sources,
# for the actual private/ephemeral roots and hostname used by this run. A
# second structural scan covers credentials and PID/argv-shaped derivatives;
# checked-in sources are excluded only from that generic vocabulary scan, not
# from actual private values. No retained-file producer runs after this point.
privacy_require_no_match() {
  local label=$1
  local scan_rc=0
  shift
  rg "$@" >/dev/null || scan_rc=$?
  case $scan_rc in
    0)
      printf 'privacy scan rejected %s\n' "$label" >&2
      return 1
      ;;
    1)
      return 0
      ;;
    *)
      printf 'privacy scan failed while inspecting %s (rg exit %s)\n' \
        "$label" "$scan_rc" >&2
      return 1
      ;;
  esac
}

for private_value in "$HOME/" "$repo_root/" "$scratch/" "$(hostname)"; do
  [[ -n $private_value ]] || continue
  privacy_require_no_match 'retained private value' \
    -a --no-ignore -F -n --hidden -- "$private_value" "$output_dir"
done
privacy_require_no_match 'retained credentials or process identity' \
  -a --no-ignore -n --hidden \
  'https?://[^/@:]+:[^/@]+@|(^|[^[:alpha:]])pid([^[:alpha:]]|$)|user(name)?=' \
  -g '!**/measurement-sources/**' "$output_dir"

(
  cd "$output_dir"
  printf 'schema=rustbgpd.rrharness-comparison.v1\n' >COMPLETED
  printf 'matrix_complete=1\ngates=%s\nprofiling=%s\n' "$receipt_gates" "$profiling" >>COMPLETED
  [[ $receipt_gates != pinned ]] || printf 'throughput_gates_passed=1\n' >>COMPLETED
)

printf 'complete rrharness receipt (%s): %s\n' "$receipt_status" "$output_dir"
