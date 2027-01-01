# Contributing

## Development Setup

- Rust 1.95+ (edition 2024; the workspace `rust-version` in `Cargo.toml`)
- `protobuf-compiler` (`apt-get install protobuf-compiler` on Debian/Ubuntu)
- Linux x86_64 for native daemon/runtime CI; Linux aarch64 is cross-built
- Non-Linux work is limited to portable components; see the
  [platform support contract](SUPPORT.md#platform-support)
- Docker + [containerlab](https://containerlab.dev/) for interop tests

## Building

```bash
git clone https://github.com/lance0/rustbgpd
cd rustbgpd
cargo build --workspace          # builds rustbgpd + rbgp
cargo test --workspace
```

Dev and test builds keep only line tables for workspace crates and no
debuginfo for dependencies, so backtraces show file and line but a debugger
cannot inspect local variables. Set `CARGO_PROFILE_DEV_DEBUG=true` for full
debuginfo in workspace crates, and also pass
`--config 'profile.dev.package."*".debug=true'` to cover dependencies.

## Code Style

```bash
cargo fmt                                              # Format
cargo clippy -p rustbgpd-rib --all-targets -- -D warnings # RIB default features
cargo clippy --workspace --all-targets -- -D warnings  # Lint with warnings as errors
cargo test --workspace                                 # All tests
```

All PRs must pass (enforced by CI in `.github/workflows/ci.yml`):
- `cargo fmt --check`
- `python3 scripts/check-clippy-reasons.py`
- `cargo clippy -p rustbgpd-rib --all-targets -- -D warnings`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`

Documentation changes additionally pass
`python3 scripts/check_public_tracker_ids.py`, enforced by
`.github/workflows/public-docs-contract.yml` because the main lane ignores
Markdown. Published docs name the thing directly, link the ADR, or cite the
GitHub PR number — never a private issue-tracker ID an external reader
cannot resolve. For a change to Markdown files only, the same workflow runs
the Rust tests that read them. When a Rust test starts reading a Markdown file, add it to
`.github/markdown-test-pins.json`; `python3 scripts/check_markdown_test_pins.py`
fails until you do.

### Optional local task runner

The repository includes an optional [`just`](https://just.systems/) task
runner for a curated local baseline. It does not add a build dependency.
`just gate` is the everyday baseline, and `just gate-ci` extends it to the
unprivileged checks in `.github/workflows/ci.yml`; neither replaces hosted CI
(see the boundary below). The contract checks require Python 3.11 or newer.
Install `just` outside the repository if you want the shortcuts:

```bash
cargo install --locked just
just --list
```

The recipes intentionally expose their direct commands:

- `just gate` runs the offline link check, the developer-tooling check,
  formatting, lightweight repository contracts, strict workspace Clippy, the
  full workspace tests, and library docs (private items included) and binary
  docs, in that order.
  This is the broad local baseline and can take several minutes on a cold
  target directory. It is composed from the tiered recipes below and runs the
  same commands in the same order as before the split. It holds the repository
  build lock (`scripts/build-lock.sh`) for its whole run, so a second gate or a
  compiling push hook that shares the target directory waits for it
  instead of building alongside it.
- `just check-fast` runs formatting and the cheap repository contracts in
  seconds without compiling anything. `just check-contracts` runs the slower
  contract checkers (public tracker identifiers, documentation paths, metric
  consumers) in a few minutes, also without compiling. `just check-devtools`
  checks the pinned developer tooling and `just check-clippy` runs the strict
  workspace lint.
- `just test-crates` runs the library unit tests of every workspace crate
  (the same command as the pre-push hook). `just test-bins` runs the unit
  tests of every binary target; the daemon's own unit tests live in its
  binary rather than a library. `just test-integration` runs every `tests/`
  integration binary. Together with the doctests these three cover what
  `cargo test --workspace` runs; each takes seconds to a few minutes on a
  warm target directory.
- `just docs` builds the library docs (private items included) and both
  binary docs.
- `just gate-rib` compiles the feature-gated RIB, transport, and API benchmark
  surfaces that the default workspace build cannot see, including the root
  FIB projection and both API feature combinations.
- The four scale harnesses are root-workspace members excluded from
  `default-members`. `cargo test --workspace` includes them; a plain
  `cargo test` does not. Build a harness explicitly with `-p` under the
  shared root `Cargo.lock`.
- `just gate-contract` executes every Criterion benchmark body once without
  collecting timings, with locked dependency resolution and fail-fast local
  behavior. The harness is Linux/GNU-Bash oriented and requires the same local
  toolchain and system libraries as those benches.
- `just fix` applies safe Clippy suggestions before formatting. Cargo's normal
  refusal to modify dirty or staged worktrees remains in force.
- `just test-feature-gated` compiles and runs the feature-gated surfaces that
  hosted CI exercises beyond the default workspace build: the wire
  `tokio-codec` adapter, the `bench-internals` bench and receipt targets
  (through `just gate-rib` and `just gate-contract`), both MRT snapshot
  allocation modes, and the root crate's `--all-features` and
  `--no-default-features` builds. The commands match `.github/workflows/ci.yml`.
- If you change a rule in a function listed in a `formal/` action map,
  update the model and its map in the same PR. Run the matching recipe
  below and check that removing the rule produces the expected failure.
  Each model's README names the sources of its rules under "Where the
  rules come from"; update the row when a rule or its source changes.
- `just check-fsm` checks the [BGP session model](formal/fsm/README.md)
  with TLC and replays its transitions and actions through `rustbgpd-fsm`.
  This optional local check requires Java.
- `just check-bestpath` checks the [best-path model](formal/bestpath/README.md)
  in Lean and replays its cases through `rustbgpd-rib`. This optional local
  check requires elan.
- `just check-aspa` checks the [ASPA path verification model](formal/aspa/README.md)
  in Lean and replays its cases through `rustbgpd-rpki`. This optional local
  check requires elan.
- `just check-rs-control` checks the
  [route-server control community model](formal/rs-control/README.md) in Lean
  and replays its cases through `rustbgpd-rib`. This optional local check
  requires elan.
- `just check-wire` checks the [Lean contracts for wire rules](formal/wire/README.md)
  and compares `rustbgpd-wire` with their models. This optional local check
  requires Lean 4.
- `just check-session-fifo` checks the
  [session control queue model](formal/session-fifo/README.md) with TLC. It
  covers read ordering behind mutations and closes, and outbound progress.
  This optional local check requires Java.
- `just check-gr` checks the [stale-route retention model](formal/gr/README.md)
  for Graceful Restart and LLGR with TLC. It is also optional, requires Java
  and takes two to three minutes.
- `just check-evpn-port-blocks` checks the
  [EVPN port block model](formal/evpn-port-blocks/README.md) with TLC: which
  bridge ports the reconciler blocks, and which ones it opens again. It is
  also optional, requires Java and takes about two minutes.
- `just check-inbound-order` checks the [RIB input queue](formal/inbound-order/README.md)
  against strict arrival order, including restart pages and End-of-RIB.
  This optional local check requires Java.
- `just check-paced-work` checks the [paced RIB model](formal/paced-work/README.md)
  with TLC, including completion under sustained input. A repeated
  Begin-of-Route-Refresh must mark exactly the live keys stale even if the
  list of resent keys overflowed. This checks key membership, not packet
  decoding. It requires Java.
- `just check-reload-model` checks the [reload generation model](formal/reload/README.md)
  with TLC. It is also optional, requires Java and takes about two minutes.
- `just check-fib-ownership` checks two
  [models of who owns a kernel route](formal/fib-ownership/README.md) with
  TLC: other programs' routes, crashes, lost replies and incomplete reads. It
  is also optional, requires Java and takes a little more than a minute.
- `just check-neighbor-run-state` checks the
  [model of when one neighbor may run](formal/neighbor-run-state/README.md)
  with TLC: enable and disable, prefix-limit stops, BFD and reload rollback.
  It is also optional, requires Java and takes about a minute.
- `just check-transaction-limits` checks the
  [neighbor transaction model](formal/neighbor-run-state/README.md#config-transactions)
  with TLC: prefix-limit stops and restart timers across confirmation, abort,
  timeout and a refused save. It is optional and requires Java.
- `just check-config-transaction` checks the
  [config transaction model](formal/config-transaction/README.md) with TLC:
  commit-confirm, the restart journal and failures at any step. It is also
  optional, requires Java and takes about two minutes.
- `just check-rtr` checks the [RPKI-to-Router model](formal/rtr/README.md) with
  TLC: version fallback, resets, expiry and the merge of several caches. It is
  also optional, requires Java and takes about a minute.
- `just check-bfd` checks the [BFD model](formal/bfd/README.md) with TLC: two
  ends with timer changes, polls, restarts, shutdowns and lost packets. It is
  also optional, requires Java and takes about a minute.
- `just check-update-groups` checks the [update group model](formal/update-groups/README.md)
  with TLC: what each client has been sent when it falls behind, reconnects or
  changes groups. After a dataset change during a hold, clients can share
  the table again only once its exposed rows reflect the current generation.
  This checks which rows clients see, not how policy computes them. It is
  optional and requires Java.
- `just check-owed-withdrawals` checks the
  [withdrawal model](formal/owed-withdrawals/README.md) with TLC: what a slow
  client keeps through a refresh, policy change or move between groups.
  It is optional, requires Java and takes about a minute.
- `just check-route-request` checks the [route request model](formal/route-request/README.md)
  with TLC: RT-Constrain membership, prefix filters, withdrawals and the markers
  that complete a table. It is optional, requires Java and takes about a minute.
- `just check-restart-hold` checks the
  [planned restart model](formal/restart-hold/README.md) with TLC: what slow
  and returning clients keep while selection or End-of-RIB waits. Release
  must wake even a caught-up client with a late resend request. A new hold
  must preserve work another family can send. This checks scheduling, not
  socket delivery. It is optional and requires Java.
- `just check-eor-wait` checks the [End-of-RIB model](formal/eor-wait/README.md)
  with TLC: startup neighbors, reloads and refresh answers while another
  family waits. This optional check requires Java.
- `just check-session-takeover` checks the
  [model of session takeover](formal/session-takeover/README.md) with TLC:
  collisions, early reconnects, range members and retained routes. It is also
  optional, requires Java and takes a little more than a minute.
- `just check-kept-routes` checks the [kept route model](formal/kept-routes/README.md)
  with TLC: a neighbor's routes run through a new policy or new RPKI data while
  updates, refreshes and disconnects arrive. Busy retries must coalesce,
  changes during service must survive, and reconnect must clear old work.
  This checks retry ownership, not validation results. It is optional and
  requires Java.
- `just check-outbound-limits` checks the
  [outbound limit model](formal/outbound-limits/README.md) with TLC: a client
  whose prefix limit changes while it is behind. If later checks reject
  offers from a partial scan and the limit withheld none, recovery must
  scan the whole family for eligible prefixes that still fit. This checks the
  recovery decision, not individual policy rules. It is optional and
  requires Java.
- `just check-private-reload` checks the
  [private reload model](formal/private-reload/README.md): what a client has
  before End-of-RIB, when a tighter policy can report convergence, and whether
  the table settles after changes stop. This optional check requires Java.
- `just check-model-functions` names the models whose listed functions changed
  since somebody last compared the two. `formal/<model>/functions.txt` holds
  each function with a digest of its text at that review. If you change such a
  function, read `just check-model-functions --diff MODEL` against the model.
  If a rule changed, update the model. Then run
  `just check-model-functions --renew MODEL` in the same pull request and say
  there why the model holds: renewing means that you read this diff against the
  model. CI adds a warning, never a failure, to a pull request that changes a
  listed function without renewing. Two pull requests that renew the same model
  conflict on purpose: resolve the list, then read the diff and renew again.
  List only functions that decide what the model states. The check reads names
  and text, not calls, so it cannot see a changed helper or a wrong assumption
  about a neighbor. The `aspa`, `bestpath`, `fsm`, `kani`, `rs-control` and
  `wire` checks run the Rust code itself and need no list. All other models
  describe the code by hand and have one.
- `just check-formal` runs all formal checks one after another, or only those of
  the models you name. The `formal-models.yml` workflow runs them every Sunday
  night (US Eastern) and on request, together with `check-model-functions` over
  main. It fails if a check fails or a function changed without a renewal, and
  lists each model's result, time and states. A new `formal/<model>/check.sh`
  joins it without further setup.
- `just test-ignored` runs the `#[ignore]`d receipts that need no privileges,
  extra environment, or release build: the RIB sizing harnesses, the extended
  update-group fault corpus, the policy-set allocation receipts, the
  quickstart shutdown recurrence proof, and the `rbgp` route-diff scale
  receipt. It finishes in under a minute on a warm target directory, adds
  minutes of feature-gated builds on a cold one, and allocates a few hundred
  MB. The `justfile` comment above the recipe names the ignored tests it
  leaves out and why.
- `just netns [selector]` runs the privileged network-namespace tests in
  Docker through `crates/evpn-linux/tests/docker/run-netns-tests.sh`; the
  selector defaults to `all` and the harness header lists the others.
- `just lab <name> <phase>` drives a guided local lab from `labs/`: `name` is
  `quickstart`, `ixp`, `rr`, or `monitoring`, and `phase` is `up`, `verify`,
  `break`, `explain`, or `down`.
- `just gate-msrv` runs `cargo check --locked --workspace --all-targets` on
  the toolchain named by the workspace `rust-version` in `Cargo.toml`, as the
  `msrv` CI job does, in a separate `msrv-<version>` target subdirectory. It
  exits with an install hint when that toolchain is missing
  (`rustup toolchain install <version> --profile minimal`).
- `just gate-ci-steps [job...]` runs every named script step of the `core`,
  `scale_receipts` and `scale_route_work` CI jobs in workflow order, read
  directly from `ci.yml`: the workflow and installer contracts, the SRv6
  receipt replays, the committed performance-receipt verifiers, the
  scale-harness and receipt-classifier checks, and the limited-client
  route-work matrix. `scripts/run_ci_steps.py` lists the steps it
  skips and why, and fails when a listed step no longer exists or a new step
  needs hosted-only context. The steps need `shellcheck` and `ripgrep`, and
  the scale step starts a local daemon. `just gate-ci-steps --dry-run` prints
  the plan.
- `just gate-ci` runs `just gate`, `just test-feature-gated`,
  `just gate-ci-steps`, and `just gate-msrv` in sequence. It takes tens of
  minutes and includes the Criterion smoke, so do not run another gate
  beside it.
- `just gate-release [--mode release] [--heavy]` runs the
  checks that otherwise first fail on a release commit: the metric
  release-note contract, the `changelog.d/` fragment assembly, the
  `CHANGELOG.md` heading of every publishable crate, and the crate README and
  embedding-guide dependency snippets and workspace pins against the crate
  manifests. On a release
  commit, or with `--mode release`, it also requires that no fragment remains,
  dated crate headings, released crate README wording, and the root
  `CHANGELOG.md` section that the release workflow extracts; otherwise it
  lists those checks as skipped. `--heavy`
  adds `cargo audit`, the release build, and the publish dry-run.
- `just fuzz-list` prints every cargo-fuzz `<crate> <target>` pair from the
  fail-closed inventory in `scripts/check_fuzz_target_inventory.py`.
  `just fuzz <crate> <target> [args]` runs one listed target from its owning
  crate on the pinned nightly toolchain and passes any extra arguments to
  libFuzzer.
- `just bench-list` prints every Cargo bench target with its required
  features and every benchmark driver with the `bench-*` recipe that runs it.
  `just bench <package> <target> [args]` measures one target pinned to the
  core in `RUSTBGPD_BENCH_CORE` under the shared host lock, and
  `just bench-compare <package> <target> <base> <head>` runs the Criterion
  A/B with four alternating attempts. The scale and receipt drivers have their
  own recipes; `bench/README.md` lists them. No `gate` recipe runs a
  benchmark.

Hosted checks remain authoritative. A draft pull request runs core CI
(`ci.yml`) but skips the Interop and Kernel Dataplane labs, which run on the
same head once the pull request is marked ready for review. `just gate-ci`
covers the unprivileged checks in `ci.yml`. The privileged kernel job and
the other workflows under `.github/workflows/`, including interop,
kernel-dataplane, container, and release, run in CI.

Privileged network-namespace tests require Linux, `EVPN_LINUX_NETNS=1`, and
`CAP_NET_ADMIN` plus `CAP_SYS_ADMIN`; use
`crates/evpn-linux/tests/docker/run-netns-tests.sh` (or `just netns`) as
documented in that harness's README. Neither prerequisite is installed or
enabled by `just gate`.

Treat the `justfile` as a convenient reviewed snapshot, not a single source of
truth. Check the applicable workflows when changing CI or preparing a merge.

### Comparison documentation

Describe every project by capability and scope, pin the compared release, and
cite the primary in-tree or upstream source. Do not publish hand-maintained
counts of external tests, targets, features, or RFCs. Apply the same rule to
rustbgp: a current project count is acceptable only when a machine check keeps
it current.
RFC-defined enumerations, immutable dated receipts, and historical milestones
are not volatile census claims. Keep `Yes` / `Partial` / `No` verdicts, with
notes or footnotes that state the exact scope behind each verdict.

### Replaying update-group faults

The PR-sized parameterized fixed-scenario corpus compares the grouped manager
path with the forced-per-peer oracle under bounded channel saturation, dirty
policy regroup, stale and replacement session generations, RT-Constrain/ORF
membership churn, and Add-Path cap changes. One fixed schedule deliberately
combines saturation, a dirty regroup, and current/superseded session traffic
rather than testing only those faults in isolation:

```bash
cargo test -p rustbgpd-rib deterministic_fault_corpus -- --nocapture
```

Failure output includes the scenario name, seed, comparison mode, original
operation indices, and ordered operation log. To run the hard-capped 24-seed
corpus used by the weekly GitHub-hosted workflow:

```bash
cargo test -p rustbgpd-rib deterministic_fault_corpus_extended -- --ignored --nocapture
```

Seeds vary valid fixture identities; they do not randomize operation ordering
or scenario length. The defaults are seed start `0x35700000`, 24 fixture sets,
and at most 64 operations per schedule. Replay one exact failing scenario and
its original operation indices with:

```bash
RUSTBGPD_UPDATE_GROUP_SEED_START=0x35700007 \
RUSTBGPD_UPDATE_GROUP_SEED_COUNT=1 \
RUSTBGPD_UPDATE_GROUP_MAX_OPS=64 \
RUSTBGPD_UPDATE_GROUP_SCENARIO=dirty-policy-regroup-transitions \
RUSTBGPD_UPDATE_GROUP_OP_INDICES=0,1,2,7,8 \
cargo test -p rustbgpd-rib --lib \
  manager::tests::update_groups_fault_corpus::deterministic_fault_corpus_extended \
  -- --ignored --exact --nocapture
```

Indices always refer to the original fixed schedule, even after operations are
removed. `RUSTBGPD_UPDATE_GROUP_OP_INDICES=none` explicitly selects an empty
retained set; an empty set is useful for exact replay/serialization but is
rejected as a minimizer candidate because it omits required session setup.
Omit `RUSTBGPD_UPDATE_GROUP_OP_INDICES` to retain the full named scenario.

To shrink a reproduced failure, add `RUSTBGPD_UPDATE_GROUP_MINIMIZE=1` to that
exact seed/scenario command. The reducer is capped at 64 candidate evaluations
by default; set `RUSTBGPD_UPDATE_GROUP_MINIMIZE_EVALUATIONS` to `1..=256` to
change the cap. Each baseline/candidate runs as a separate invocation of the
current test executable with a 20-second wall-clock deadline, so a hung
operation or detached manager task is killed and reaped before the next case.
Only the same normalized failure classification is accepted. Session-start
boundaries and assertion prerequisites are retained to avoid shrinking into a
different, structurally invalid fixture. Output always prints the best replay,
the evaluation count, and whether a complete single-deletion pass established
that no remaining removable operation preserves the failure.

On failure, the weekly workflow extracts the exact seed/scenario marker,
appends the bounded minimizer run to `update-group-fault.log`, uploads that log
as a failure-only artifact, and then exits with the original corpus status.

`RUSTBGPD_UPDATE_GROUP_SEED_COUNT` must be `1..=64`; max operations must be
`18..=64`, where 18 is the longest fixed schedule and is test-ratcheted when a
schedule changes. Every path must finish with the terminal sentinel in the
current transport generation; equal empty, truncated, or predecessor-session
streams fail before grouped/per-peer equality is considered. Invalid values,
unknown scenarios, out-of-range operation indices, and overflowing seed ranges
fail before a manager starts. The corpus uses virtual time and hard caps; it is
not a replacement for a live or multi-day soak.

The clippy-reason ratchet discovers every production source tree in the Cargo
workspace through `cargo metadata`, including the daemon, crates, tools, and
workspace benchmark packages. Any `#[allow(clippy::...)]` or
`#[expect(clippy::...)]` there must include `reason = "..."` explaining why
the escape hatch is intentional. New workspace packages are covered without
maintaining a second crate list.

### Developer lint gate

The developer-tooling gate uses actionlint 1.7.12 and Ruff 0.16.0. On Linux
amd64, install those exact binaries once into a new local directory, prove the
negative fixtures, and run the live checks with:

```bash
tools="${XDG_DATA_HOME:-$HOME/.local/share}/rustbgpd/developer-linters-1.7.12-ruff-0.16.0"
.github/scripts/install-developer-linters.sh "$tools"
PATH="$tools:$PATH" python3 scripts/check_developer_tooling.py --self-test
PATH="$tools:$PATH" python3 scripts/check_developer_tooling.py
```

The installer rejects an existing destination instead of partially updating
it. After the first install, reuse the final two commands. The checker rejects
any other tool versions, runs Ruff from the repository root, and lets
actionlint discover every workflow under `.github/workflows/`.

The initial Ruff boundary targets Python 3.11, keeps the 100-character line
length setting, and enables only `E9`, `F`, and `B`. `B904` and `B905` are
temporarily ignored so enabling lint does not bundle exception-chaining or
`zip(strict=...)` behavior changes. The two exact per-file migration exceptions
are recorded in `pyproject.toml`; new blanket or directory-wide exceptions are
not part of this boundary. actionlint runs with its ShellCheck and Pyflakes
integrations disabled; the existing explicitly scoped ShellCheck commands
remain responsible for shell scripts.

### Protobuf schema lint

`buf.yaml` configures buf 1.73.0 for `proto/rustbgpd.proto` and
`proto/rustbgpd_dialout.proto`; the vendored OpenConfig tree under
`proto/github.com/` is skipped. `buf lint` runs a narrow, explicit rule set:
enum zero values end in `_UNSPECIFIED`, enum values carry the enum-name prefix,
and enum, field, message, oneof, service, RPC, file, and package names follow
the usual case and package-version rules. `buf breaking` uses the `WIRE_JSON`
category plus `PACKAGE_NO_DELETE`, `PACKAGE_SERVICE_NO_DELETE`, and
`RPC_NO_DELETE`, so a renumbered field, a changed wire type, a renamed field or
enum value, or a deleted package, service, or RPC fails against the base.
Moving a definition between files of the same package is allowed.
`scripts/check_proto_names.py` rejects a field name that collides with a
function generated for clients, such as `has_x` beside `optional string x`.
Run all of them with:

```bash
just proto-lint                # compare against origin/main
just proto-lint <base-ref>     # compare against another commit
```

The recipe runs `scripts/check-proto.sh`. It uses `buf` from `PATH` only at the
exact pinned version; otherwise, on Linux x86_64, it installs the
checksum-verified release into
`${XDG_DATA_HOME:-$HOME/.local/share}/rustbgpd/buf-1.73.0`. On other platforms
install buf 1.73.0 on `PATH`, for example with
`go install github.com/bufbuild/buf/cmd/buf@v1.73.0`. CI runs the same script
in the `core` job: pull requests compare against the base they merge into, and
pushes to `main` compare against the commit `main` pointed to before the push.

New schema elements follow the rules; do not add an ignore to avoid naming a
new enum value `_UNSPECIFIED`. When an existing name has to stay because
renaming it would break clients, ignore the specific rule on that enum or
message with a leading comment, and put the reason on the line above it:

```proto
// Pre-existing alpha EVPN value names; renaming them would break JSON clients.
// buf:lint:ignore ENUM_ZERO_VALUE_SUFFIX
enum EvpnRuntimeLifecycle {
```

Do not add `lint.ignore_only` entries to `buf.yaml`: they work per file and
would disable a rule for the whole schema. A deliberate pre-v1 breaking change,
including removing an RPC or service, adds a `breaking.ignore_only` entry naming
the failing rule (for example `RPC_NO_DELETE`) and file in the same pull
request, records the break in the changelog and upgrade notes, and removes the
entry in a follow-up once the change is on `main`.

### Pre-commit hooks

We ship a `.pre-commit-config.yaml` that runs `cargo fmt --all` on commits
that touch Rust files. On relevant pushes it runs
`cargo clippy --locked --workspace --all-targets -- -D warnings` and the
workspace library tests, plus rustdoc when Rust sources, manifests, lockfiles,
protobuf schemas, embedded policy, or Cargo/toolchain configuration change.
Clippy, tests, and rustdoc wait for the push so a series of commits pays for
them once. Prose-only pushes skip Rust builds; run `just links` and the
relevant documentation contracts for those changes. The hooks are a local
subset, not an exact CI mirror or a guarantee that a pull request is ready.

The push checks skip a tree they have already passed. `scripts/hook-once.sh`
records each pass under the clone's Git directory, keyed by the check, its
command, the committed tree, and the Rust toolchain, so a re-push or a second
worktree at the same commit does not run them again; the hook prints one line
saying so. A working tree with uncommitted or untracked files always runs the
checks and records nothing. Variables that change what the tests check, such as
`ORACLE_STRICT` and `PROPTEST_CASES`, are part of the key, and a fixture-blessing
variable such as `BLESS` bypasses the cache. Run `HOOK_ONCE_DISABLE=1 git push`
to force the checks.

Set it up once:

```bash
# Recommended: prek (fast Rust port, drop-in compatible)
cargo install --locked prek

# Or via standalone installer (no Rust toolchain needed)
curl -LsSf https://github.com/j178/prek/releases/latest/download/prek-installer.sh | sh

# Install both configured hook types and replace superseded legacy hooks
just hooks  # equivalent to prek install --overwrite

# Or with the original Python pre-commit
pipx install pre-commit
pre-commit install --hook-type pre-commit --hook-type pre-push
```

Before installing, preserve any custom Git hooks you still need. Without
`--overwrite`, prek retains older hooks as `<hook>.legacy` and runs them before
the configured hooks, which can duplicate fmt and Clippy. `just hooks` removes
those legacy hooks; it keeps the checks in `.pre-commit-config.yaml`.

After install, hooks run automatically. To run the commit hook manually
against staged files: `prek run` (or `pre-commit run`). To run the push checks
without pushing: `prek run --stage pre-push --all-files`.

Run `just links` to check links between tracked Markdown files without network
access. It requires lychee 0.24.2 and prints the pinned install command when the
binary is missing or has a different version. Hosted pull-request checks use
the same offline boundary; a weekly lane checks external destinations.

### Conventions

- No `unsafe` code without a `SAFETY` comment and strong justification
- Keep lines under 100 characters when possible
- `#![deny(unsafe_code)]` on every crate — this is enforced, not advisory

For CLI commands, use verbs by meaning: `list` inspects a collection, `get`
inspects one named object, `set` creates or replaces a full definition, `add`
creates a resource or injects a route, `delete` removes it, and `explain`
diagnoses a decision. Do not make a create-only `add` an alias for a replacing
`set`. Preserve existing bare-noun inspection shortcuts and EVPN mutation
names such as `add-mac-ip`; their existing paths remain compatible. Keep
help examples close to the command definition and parse-test the displayed
invocations. The detailed flag conventions live in `crates/cli/src/main.rs`.

Maintained documentation may opt into the lightweight conformance fences with
`<!-- rbgp-cli-conformance -->` or
`<!-- rustbgpd-config-conformance -->`. The first parses marked `rbgp` argv
through the real Clap tree; register each marked document and its total command
count in `curated_documentation_commands_parse_with_the_real_cli` in
`crates/cli/src/main.rs`. The second is currently the explicitly selected
`rr-pair-day2.md` snippet in `marked_documentation_config_parses_with_the_real_schema`
in `src/config/tests/mod.rs`. They check command and configuration syntax only,
not daemon output, direction or policy intent, log literals, or protocol
behavior.

### Logging style

Log event field names are an operator interface: JSON log pipelines and
dashboards key on them. Renaming a field needs a `changelog.d/` fragment that
names the old and new field.

- Name a BGP peer's address `peer` in every event about that peer, inside or
  outside its session span: `info!(peer = %address, "peer deleted")`. Do not
  add `address`, `peer_addr` or `peer_ip` event fields. The session span keeps
  its own `peer_addr` field, which operators use in `RUST_LOG` span filters.
  Give other endpoints their own names, such as `client` for gRPC and metrics
  connections, `collector` for BMP and `server` for RTR.
- Use `%` (Display) for values that have an operator-facing text form, such as
  addresses, prefixes, ESIs and errors. Use `?` (Debug) only for types without
  one.
- Record an error as a field, `error = %e`, instead of interpolating it into
  the message. Keep the message fixed and put variable values in fields, so
  the message can be searched for.
- Pick the level by what the operator should do:
  - `error`: the daemon or a subsystem cannot do what it is configured to do
    and needs operator action.
  - `warn`: something was rejected, degraded or deferred, and the operator may
    need to act.
  - `info`: an expected state change, such as a session transition, a peer
    added or removed, or a reload applied.
  - `debug`: detail for diagnosing one peer or code path.
  - `trace`: per-message or per-route detail.

### Postmortem artifacts

Any postmortem doc that cites raw data — soak runs, scale tests,
interop captures — copies the load-bearing artifacts into
`docs/artifacts/<topic>/<run-id>/` and references them by
repo-relative path. The doc body either inlines the load-bearing
numbers or links the in-repo files; it must not depend on machine-
specific paths or "preserved on host X" language. Host-side run
trees (e.g., `tests/soak/runs/...`) stay gitignored — they're
per-machine working directories, not the published record. A
`README.md` next to the artifacts explains what each file is and
points back at the postmortem.
Performance receipts follow the slimmer
[receipt convention](docs/perf/README.md#writing-a-receipt): a curated
comparison JSON and an artifacts README with one hash per stored file, not
raw-file digest rosters or seals.

## Commit Messages

Commits, pull request titles, and squash-merge titles use the project's
`type(scope): summary` convention. It is a convention only: no hook or CI
check enforces it.

- **Type**, chosen by what the change does: `feat` adds behavior, `fix`
  corrects behavior, `perf` improves measured performance, `refactor` preserves
  behavior, `docs` changes documentation, `test` changes tests, `build` changes
  dependencies or build tooling, `ci` changes automation, and `chore` covers
  remaining maintenance such as release preparation.
- **Scope**: one lowercase name for the main subsystem, such as `api`, `cli`,
  `rib`, `wire`, `fsm`, `transport`, `policy`, `evpn`, `rpki`, `bmp`,
  `config`, `bench`, `docs`, or `repo`. Prefer an existing scope, and use the
  dominant subsystem when a change spans several crates.
- **Summary**: a lowercase imperative phrase with no trailing period that
  describes the resulting change. Keep the whole subject under 72 characters
  when practical.
- **Body**: optional. Add one only to explain a non-obvious reason, a
  compatibility impact, or a limitation.

Examples from the history:

```
fix(config): apply dataset binding changes through compensated generations
feat(api): expose reconstructed srv6 function sids
test(docs): fence curated cli and config examples
docs(soak): publish flagship receipts for two failed 24-hour runs
chore(release): prepare v0.70.0
```

Older commits use capitalized, unprefixed subjects; leave that history as it
is.

## Project Structure

```
src/main.rs              # Binary entry point — config, wiring, shutdown
src/config/              # TOML config types, loading, validation
src/metrics_server.rs    # Prometheus /metrics HTTP endpoint
crates/
  wire/                  # BGP codec — zero internal deps, independently publishable
  fsm/                   # RFC 4271 state machine — pure, no I/O
  bfd/                   # RFC 5880 BFD: control-packet codec + sans-IO session state machine (single-hop / multihop encapsulation lives in the daemon actor)
  transport/             # Tokio TCP glue — session runtime, BMP event emission
  rib/                   # RIB data structures, best-path selection, route distribution
  policy/                # Match + modify + filter engine: prefix, community, AS_PATH regex, RPKI
  rpki/                  # RPKI origin validation: RTR client (RFC 8210), VRP table
  bmp/                   # BMP exporter (RFC 7854): codec, per-collector client, manager
  mrt/                   # MRT dump export (RFC 6396): codec, writer, manager
  evpn/                  # EVPN local VTEP domain model (RFC 7432 / RFC 8365 / RFC 9136): EvpnInstance, IpVrf, RouteTarget, origination + projection state machines (kernel-free)
  evpn-linux/            # Linux kernel dataplane for EVPN VTEP mode (#[cfg(target_os = "linux")]): rtnetlink reconciler, FDB / link / IP-VRF dumps, RTNLGRP_NEIGH classifier, RTNLGRP_IPV4_ROUTE / RTNLGRP_IPV6_ROUTE route observer (Gate 9 slice 6), L3 FIB programming (Gate 9 slice 6 PR B), nexthop_raw raw-netlink FDB-NHG primitive + group_state refcount + nh_id_alloc tag bits (ADR-0059 aliasing-ECMP)
  api/                   # gRPC server (tonic) — fourteen services (thirteen native rustbgpd.v1 + vendored gnmi.gNMI)
  telemetry/             # Prometheus metrics + structured tracing
  tls/                   # Shared TLS 1.3 policy for the gRPC listener and rbgp
  cli/                   # rbgp — gRPC CLI with human-readable and JSON output
proto/                   # gRPC proto definitions (rustbgpd.v1)
tests/interop/           # Containerlab topologies and configs
examples/                # Runnable configurations and client examples
labs/                    # Local labs (quickstart, RR, IXP, monitoring, SONiC sidecar)
formal/                  # Formal models and the scripts that check them
tools/                   # Companion tools: rs-config-render, MCP server, GoBGP bridge
integrations/            # Third-party integrations (IXP Manager)
docs/README.md           # Documentation table of contents
  tutorials/             # Learn by running an example
  how-to/                # Task guides and contributor procedures
  cookbook/              # Complete deployment recipes and operator runbooks
  reference/             # Configuration, API, protocol, and compatibility contracts
  explanation/           # Architecture, design, roles, and comparisons
  project/               # Roadmap, release guidance, and archived history
  adr/                   # Architecture decision records
  perf/                  # Dated performance receipts
  soaks/                 # Soak reports and acceptance gates
  artifacts/             # Raw evidence supporting published findings
  images/                # Logos and illustrations
bench/                   # Standalone performance harnesses and runner scripts
benches/                 # Root-package Cargo benchmark targets
```

The [architecture guide](docs/explanation/architecture.md) describes the workspace boundaries.
`bench/` holds standalone harnesses and their runner scripts; `benches/` holds the root package's Cargo benchmark targets.

### Dependency Rules

These are not guidelines — they are enforced invariants:

- `wire` depends on nothing internal — it is a pure codec library
- `fsm` depends only on `wire` types
- `fsm` never imports tokio, never touches I/O
- `policy` depends only on `wire`
- `rpki` depends only on `wire`
- `telemetry` and `tls` have no internal dependencies; `bmp` depends on `wire` and `telemetry`
- `rib` depends on `wire`, `policy`, `telemetry`, `rpki`, and `bmp`
- `transport` owns BGP peer session I/O and drives the FSM — it depends on `wire`, `fsm`, `rib`, `policy`, `rpki`, `telemetry`, and `bmp`
- `evpn` is the local-VTEP domain crate — depends only on `wire`, never on `rib` or `transport`, never programs the kernel
- `evpn-linux` is the Linux kernel dataplane for EVPN VTEP mode — depends only on `evpn`, never on `rib` or `transport`
- `cli` depends only on `wire`, `policy`, and `tls` (client-only proto stubs; dev tests also use `api`, `evpn`, `telemetry`, and `bmp`)

### Bumping Dependencies

`.cargo/config.toml` sets `registry.global-min-publish-age = "3 days"`, so
`cargo update` and `cargo add` skip crate versions published in the last three
days and report which versions they held back. Versions already in `Cargo.lock`
and `--locked` builds are unaffected, and `cargo install` ignores the window.
For an urgent security fix, override it for that one command:
`CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>`.
Toolchains older than Rust 1.100 ignore the setting.

## Pull Request Process

1. Fork the repository
2. Create a feature branch from `main`
3. Make changes, ensure all checks pass
4. Submit PR with a clear description

### What to Include

- **Bug fixes:** Steps to reproduce, how you verified the fix
- **New protocol behavior:** RFC citation and proposed interop test
- **New features:** Add a `changelog.d/` fragment and update relevant docs

### Documentation Update Discipline

The website consumes the destination-to-source mapping in
[`docs/site-manifest.json`](docs/site-manifest.json). When moving a listed page,
update its source path and preserve its destination, which determines the public
site URL. Run `python3 -m unittest scripts/test_check_site_manifest.py` and
`python3 scripts/check_site_manifest.py`; the public docs workflow also runs both.

Use [docs/README.md](docs/README.md) as the documentation table of contents. Add each
maintained page to its task category and directory index. Use lowercase-kebab filenames;
keep published cookbook paths and anchors stable.

Start each maintained page with one H1 on line 1, then its document-class line and a
short, plain sentence describing what the reader will learn or do. Use the existing
`CURRENT`, `REFERENCE`, or `HISTORICAL` classes. Preserve dated receipts and decision
records rather than rewriting them to describe current behavior.

Multi-PR batches often touch the same release and roadmap files. Keep doc
updates low-conflict and reviewable:

- **Changelog entries:** add one fragment file per user-visible change under
  [`changelog.d/`](changelog.d/README.md) (`### <Category>` on the first
  line, then `- ` bullets in the `CHANGELOG.md` style) instead of editing the
  `CHANGELOG.md` `[Unreleased]` section, which is assembled from the fragments
  at release preparation. Prefer one compact entry per PR concern.
  `just check-changelog-fragments` validates the pending fragments.
- **docs/project/roadmap.md:** use one row or checkbox per concern. When a PR ships one
  slice of a broader item, update that row in place with a short "shipped /
  remaining" sentence instead of rewriting surrounding roadmap prose.
- **Feature tracking docs:** in `docs/how-to/evpn-alpha-soak.md`,
  `docs/project/evpn-enablement.md`, and similar matrices, update the exact gate or row
  your PR owns. Avoid broad summary rewrites unless the feature state actually
  changed across the whole page.
- **Process-only docs PRs:** do not add a changelog fragment unless the
  process change affects users or operators. The PR description should explain
  the intentional no-op.

### What Requires Discussion First

- Architectural changes (open an issue)
- New protocol extensions (open an issue with RFC citation)
- Changes to design constraints (these are non-negotiable — read the [design document](docs/explanation/design.md))

## Interop Testing

Every protocol feature must be validated against real peers in containerlab.
Unit tests are necessary but not sufficient.

```bash
# Build the lab image and confirm it matches this tree
docker build --target dev -t rustbgpd:dev .
scripts/source-id.sh --check rustbgpd:dev

# Deploy a test topology
containerlab deploy -t tests/interop/m0-frr.clab.yml

# Tear down
containerlab destroy -t tests/interop/m0-frr.clab.yml
```

The scripted runners and per-lab prerequisites are in
[docs/interop.md](docs/interop.md#running-interop-tests).

## License

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as MIT/Apache-2.0, without any additional terms or conditions.
