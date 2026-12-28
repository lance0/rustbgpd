#!/usr/bin/env bash
set -euo pipefail

# The driver requires a clean invoking checkout, so exercise it from a fresh
# detached worktree at HEAD rather than trusting the caller's tree (CI leaves
# build output around; a developer may have edits in flight).
if [[ -z ${RRHARNESS_DRIVER_TEST_WORKTREE:-} ]]; then
  origin=$(git rev-parse --show-toplevel)
  worktree=$(mktemp -d "${TMPDIR:-/tmp}/rrharness-driver-test.XXXXXX")
  rmdir "$worktree"
  # shellcheck disable=SC2317,SC2329 # Invoked indirectly by the trap below.
  cleanup_worktree() {
    git -C "$origin" worktree remove --force "$worktree" >/dev/null 2>&1 || true
  }
  trap cleanup_worktree EXIT INT TERM
  git -C "$origin" worktree add --detach "$worktree" HEAD >/dev/null
  (cd "$worktree" && RRHARNESS_DRIVER_TEST_WORKTREE=1 bench/tests/test-rrharness-driver.sh)
  exit
fi

repo=$(git rev-parse --show-toplevel)
driver="$repo/bench/scale/compare-rrharness.sh"
pin="$repo/bench/scale/rebaseline/lan395-run-pin.env"
diff_path=crates/rib/src/manager/distribution/mod.rs

marker="$repo/.rrharness-dirty-probe"
external_driver=$(mktemp "${TMPDIR:-/tmp}/compare-rrharness.XXXXXX")
privacy_fixture=$(mktemp -d "${TMPDIR:-/tmp}/rrharness-privacy.XXXXXX")
cleanup() {
  rm -f "$marker" "$external_driver"
  rm -rf "$privacy_fixture"
}
trap cleanup EXIT INT TERM

pin_value() {
  local key=$1
  awk -F= -v key="$key" '$1 == key { print substr($0, length(key) + 2) }' "$pin"
}

expect_rc() {
  local expected=$1 label=$2 rc=0
  shift 2
  "$@" >/dev/null 2>&1 || rc=$?
  [[ $rc -eq $expected ]] || {
    printf '%s returned %s instead of %s\n' "$label" "$rc" "$expected" >&2
    exit 1
  }
}

base=$(pin_value base_commit)
head=$(pin_value head_commit)
[[ -n $base && -n $head ]]
git -C "$repo" cat-file -e "${base}^{commit}"
git -C "$repo" cat-file -e "${head}^{commit}"

"$driver" --help >/dev/null
"$driver" --validate-only --base "$base" --head "$head" >/dev/null
"$driver" --validate-only --base "$base" --head "$head" \
  --pin "$pin" --diff-path "$diff_path" >/dev/null

expect_rc 2 'missing --base' "$driver" --validate-only --head "$head"
expect_rc 2 'identical refs' "$driver" --validate-only --base "$head" --head "$head"
expect_rc 2 'pinned ref drift' "$driver" --validate-only \
  --base "${base}~1" --head "$head" --pin "$pin" --diff-path "$diff_path"
expect_rc 2 '--pin without --diff-path' "$driver" --validate-only \
  --base "$base" --head "$head" --pin "$pin"
expect_rc 2 '--diff-path without --pin' "$driver" --validate-only \
  --base "$base" --head "$head" --diff-path "$diff_path"
expect_rc 2 'pinned diff drift' "$driver" --validate-only \
  --base "$base" --head "$head" --pin "$pin" --diff-path bench/scale/rrharness/README.md

"$driver" --validate-only --base "$base" --head "$head" --max-regression 10 >/dev/null
"$driver" --validate-only --base "$base" --head "$head" \
  --pin "$pin" --diff-path "$diff_path" --max-regression 2.5 >/dev/null
expect_rc 2 'zero max-regression' "$driver" --validate-only \
  --base "$base" --head "$head" --max-regression 0
expect_rc 2 'zero-decimal max-regression' "$driver" --validate-only \
  --base "$base" --head "$head" --max-regression 0.00
expect_rc 2 'non-numeric max-regression' "$driver" --validate-only \
  --base "$base" --head "$head" --max-regression fast
rg -F -- 'gate_args+=(--max-regression "$max_regression")' "$driver" >/dev/null || {
  printf 'rrharness driver does not thread --max-regression into the gate arguments\n' >&2
  exit 1
}
rg -F 'receipt_status=regression-gate-passed' "$driver" >/dev/null || {
  printf 'rrharness driver does not report the regression-gate receipt status\n' >&2
  exit 1
}

"$driver" --validate-only --base "$base" --head "$head" --profile >/dev/null
rg -F -- '--profile' <<<"$("$driver" --help)" >/dev/null || {
  printf 'rrharness driver help does not document --profile\n' >&2
  exit 1
}

# Execute the capability probe against fake instruments. A pre-contract binary
# that ignores trailing arguments, samples by default, or omits the folded
# profile must be refused before any matrix cell runs.
(
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/rrharness-probe.XXXXXX")
  trap 'rm -rf "$scratch"' EXIT
  mkdir "$scratch/bin"
  printf '#!/bin/sh\nshift 2\nexec "$@"\n' >"$scratch/bin/taskset"
  chmod +x "$scratch/bin/taskset"
  PATH="$scratch/bin:$PATH"
  # shellcheck disable=SC2034 # Read by the extracted probe function.
  core=0
  # shellcheck disable=SC2317,SC2329 # Called by the extracted probe function.
  eval "$(sed -n '/^verify_profile_contract() {/,/^}$/p' "$driver")"

  write_probe() {
    local name=$1 body=$2
    printf '#!/usr/bin/env bash\nset -euo pipefail\n%s\n' "$body" >"$scratch/$name"
    chmod +x "$scratch/$name"
  }
  # The fake binary bodies are literal script text, not test-shell expansions.
  # shellcheck disable=SC2016
  write_probe off-ok '[[ ${*: -1} != --profile ]] || exit 9; printf "profiling off\n"'
  # shellcheck disable=SC2016
  write_probe on-ok '[[ ${*: -1} == --profile ]] || exit 9; printf "profiling on\n"; printf "x\n" >"$6.folded"'
  # shellcheck disable=SC2016
  write_probe on-no-folded 'printf "profiling on\n"'
  # shellcheck disable=SC2016
  write_probe folded-without-flag 'printf "profiling off\n"; printf "x\n" >"$6.folded"'
  write_probe silent ':'
  write_probe failing 'exit 1'

  expect_probe() {
    local expected=$1 label=$2 binary=$3 rc=0
    (verify_profile_contract base "$binary") >/dev/null 2>&1 || rc=$?
    [[ $rc -eq $expected ]] || {
      printf '%s\n' "capability probe returned $rc instead of $expected: $label" >&2
      exit 1
    }
  }
  # shellcheck disable=SC2034 # Read by the extracted probe function.
  profiling=off
  expect_probe 0 'unprofiled contract binary' "$scratch/off-ok"
  expect_probe 1 'profiled binary under the unprofiled default' "$scratch/on-ok"
  expect_probe 1 'folded output without the requested flag' "$scratch/folded-without-flag"
  expect_probe 1 'binary without a profiling mode line' "$scratch/silent"
  expect_probe 1 'failing binary' "$scratch/failing"
  # shellcheck disable=SC2034 # Read by the extracted probe function.
  profiling=on
  expect_probe 0 'profiled contract binary' "$scratch/on-ok"
  expect_probe 1 'unprofiled binary under --profile' "$scratch/off-ok"
  expect_probe 1 'missing folded profile' "$scratch/on-no-folded"
  expect_probe 1 'binary without a profiling mode line' "$scratch/silent"
)

# The driver writes results.csv's header itself; it must name every parser
# column (including the trailing cgroup ones) or the extra fields go unnamed.
driver_header=$(sed -n "s/^  '\(variant,commit,mode,[^']*\)' \\\\$/\1/p" "$driver")
parser_header=$(cd "$repo/bench/scale/rebaseline" &&
  python3 -c 'from parse_rrharness import RESULT_FIELDS; print(",".join(RESULT_FIELDS))')
[[ -n $driver_header && $driver_header == "$parser_header" ]] || {
  printf 'driver results.csv header differs from the parser RESULT_FIELDS\n' >&2
  exit 1
}

# The manifest's launch description follows the leg launch actually used.
# shellcheck disable=SC2016 # Literal driver source text, not an expansion.
for launch_pattern in '"launch": "$launch_mode"' \
  'launch_mode=direct-prebuilt-binary-with-taskset' 'launch_mode=systemd-user-scope-'; do
  rg -F -- "$launch_pattern" "$driver" >/dev/null || {
    printf 'rrharness manifest launch is not derived from the memory scope mode\n' >&2
    exit 1
  }
done

cp "$driver" "$external_driver"
chmod +x "$external_driver"
expect_rc 2 'external driver' "$external_driver" --validate-only --base "$base" --head "$head"

[[ ! -e $marker ]]
touch "$marker"
expect_rc 1 'dirty checkout' "$driver" --validate-only --base "$base" --head "$head"
rm -f "$marker"

mkdir -p "$privacy_fixture/measurement-sources" "$privacy_fixture/raw"
printf 'pid vocabulary belongs in retained reviewed source\n' \
  >"$privacy_fixture/measurement-sources/source.txt"
if rg -a --no-ignore -n --hidden \
  'https?://[^/@:]+:[^/@]+@|(^|[^[:alpha:]])pid([^[:alpha:]]|$)|user(name)?=' \
  -g '!**/measurement-sources/**' "$privacy_fixture" >/dev/null; then
  printf 'privacy scan did not exclude reviewed measurement source vocabulary\n' >&2
  exit 1
fi
printf 'username=private\n' >"$privacy_fixture/raw/private.txt"
if ! rg -a --no-ignore -n --hidden \
  'https?://[^/@:]+:[^/@]+@|(^|[^[:alpha:]])pid([^[:alpha:]]|$)|user(name)?=' \
  -g '!**/measurement-sources/**' "$privacy_fixture" >/dev/null; then
  printf 'privacy scan did not reject retained private runtime data\n' >&2
  exit 1
fi
printf 'ignored-private.bin\n' >"$privacy_fixture/.ignore"
printf '\000%s/private\n' "$HOME" >"$privacy_fixture/ignored-private.bin"
default_scan_rc=0
rg -a -F -n --hidden -- "$HOME/" "$privacy_fixture" >/dev/null || default_scan_rc=$?
[[ $default_scan_rc -eq 1 ]] || {
  printf 'privacy fixture was not hidden by the default ignore traversal\n' >&2
  exit 1
}
if ! rg -a --no-ignore -F -n --hidden -- "$HOME/" "$privacy_fixture" >/dev/null; then
  printf 'privacy scan did not inspect ignored binary content\n' >&2
  exit 1
fi

rg -F 'privacy scan failed while inspecting' "$driver" >/dev/null || {
  printf 'rrharness driver does not fail closed on privacy scanner errors\n' >&2
  exit 1
}
rg -F 'export PYTHONDONTWRITEBYTECODE=1' "$driver" >/dev/null || {
  printf 'rrharness driver does not disable retained Python bytecode writes\n' >&2
  exit 1
}
# Execute the real build/profile/path block with fake Cargo, for both source
# layouts. A nearby command string alone does not prove binary alignment.
python3 - "$driver" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

source = Path(sys.argv[1]).read_text()
assert source.count('build_variant() {') == source.count('# Cargo may print') == 1
build = 'build_variant() {' + source.split('build_variant() {', 1)[1].split('# Cargo may print', 1)[0]

def probe(program):
    for profiles in [('release', 'scale'), ('scale', 'release'), ('scale', 'scale'), ('release', 'release')]:
        with tempfile.TemporaryDirectory(prefix='rrharness build ') as temporary:
            root = Path(temporary)
            tools = root / 'tools'
            tools.mkdir()
            (tools / 'git').write_text("#!/bin/sh\nprintf 'fixture-commit\\n'\n")
            (tools / 'cargo').write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
target = Path(os.environ['CARGO_TARGET_DIR'])
args = sys.argv[1:]
binary = target / args[args.index('--profile') + 1] / 'rrharness'
binary.parent.mkdir(parents=True, exist_ok=True)
binary.write_text('#!/bin/sh\\n')
binary.chmod(0o755)
(target / 'argv.json').write_text(json.dumps(args))
(target / 'rustflags.txt').write_text(os.environ.get('RUSTFLAGS', ''))
(target / 'encoded_rustflags.json').write_text(json.dumps(os.environ.get('CARGO_ENCODED_RUSTFLAGS')))
''')
            for tool in tools.iterdir():
                tool.chmod(0o755)
            env = {k: v for k, v in os.environ.items() if k not in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')} | {'PATH': f"{tools}:{os.environ['PATH']}"}
            logs = root / 'logs'
            logs.mkdir()
            env['build_log_dir'] = str(logs)
            expected_binaries = []
            for side, profile in zip(('base', 'head'), profiles):
                tree = root / f'{side} tree'
                (tree / 'bench/scale').mkdir(parents=True)
                if profile == 'release':
                    (tree / 'bench/scale/Cargo.toml').touch()
                env[f'{side}_tree'] = str(tree)
                env[f'{side}_target'] = str(root / f'{side} target')
                expected_binaries.append(f"{env[f'{side}_target']}/{profile}/rrharness")
            for mode in ('off', 'on'):
                run_env = env | {'profiling': mode}
                result = subprocess.run(['bash', '-eu', '-c', program + '\nprintf "%s\\n" "$base_binary" "$head_binary"'], env=run_env, text=True, capture_output=True)
                assert result.returncode == 0, result.stderr
                assert result.stdout.splitlines() == expected_binaries
                for side, profile in zip(('base', 'head'), profiles):
                    args = json.loads((Path(env[f'{side}_target']) / 'argv.json').read_text())
                    assert args == ['build', '--profile', profile, '--locked', '--jobs', '1', '--manifest-path', 'bench/scale/rrharness/Cargo.toml'], args
                    assert f'command=cargo build --profile {profile} --locked' in (logs / f'{side}.log').read_text()
                    rf = (Path(env[f'{side}_target']) / 'rustflags.txt').read_text()
                    assert '-C llvm-args=-align-all-functions=6' in rf, (side, rf)
                    if mode == 'on':
                        assert '-C force-frame-pointers=yes' in rf, (side, rf)
                    else:
                        assert '-C force-frame-pointers=yes' not in rf, (side, rf)
            # When CARGO_ENCODED_RUSTFLAGS is set (even empty), cargo ignores
            # RUSTFLAGS, so the driver must append using the 0x1f separator.
            sep = '\x1f'
            align = f'-C{sep}llvm-args=-align-all-functions=6'
            frames = f'{sep}-C{sep}force-frame-pointers=yes'
            for initial, prefix in [('', ''), (f'-C{sep}target-cpu=native', f'-C{sep}target-cpu=native{sep}')]:
                for mode, expected_val in [('off', prefix + align), ('on', prefix + align + frames)]:
                    run_env = env | {'profiling': mode, 'CARGO_ENCODED_RUSTFLAGS': initial}
                    result = subprocess.run(['bash', '-eu', '-c', program + '\nprintf "%s\\n" "$base_binary" "$head_binary"'], env=run_env, text=True, capture_output=True)
                    assert result.returncode == 0, result.stderr
                    for side, profile in zip(('base', 'head'), profiles):
                        args = json.loads((Path(env[f'{side}_target']) / 'argv.json').read_text())
                        assert args == ['build', '--profile', profile, '--locked', '--jobs', '1', '--manifest-path', 'bench/scale/rrharness/Cargo.toml'], args
                        enc = json.loads((Path(env[f'{side}_target']) / 'encoded_rustflags.json').read_text())
                        assert enc == expected_val, (mode, initial, side, enc)

probe(build)
for old, new in [('base_profile=scale', 'base_profile=release'), ('[[ ! -f $base_tree/bench/scale/Cargo.toml ]] || base_profile=release', 'true'), ('cargo build --profile "$profile" --locked', 'cargo build --profile "$profile"'), ("flags='-C llvm-args=-align-all-functions=6'", "flags='-C debuginfo=1'"), ('base_binary="$base_target/$base_profile/rrharness"', 'base_binary="$base_target/release/rrharness"')]:
    assert old in build, old
    try:
        probe(build.replace(old, new, 1))
    except AssertionError:
        pass
    else:
        raise AssertionError(f'broken build stayed green: {old}')
PY
mkdir "$privacy_fixture/python-import"
printf 'VALUE = 1\n' >"$privacy_fixture/python-import/probe.py"
PYTHONPATH="$privacy_fixture/python-import" PYTHONDONTWRITEBYTECODE=1 \
  python3 -c 'import probe; assert probe.VALUE == 1'
[[ ! -e $privacy_fixture/python-import/__pycache__ ]] || {
  printf 'Python bytecode cache appeared despite the no-write fence\n' >&2
  exit 1
}

printf 'rrharness driver mechanics passed\n'
