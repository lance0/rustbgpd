# Release Checklist

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

Pre-publish smoke matrix for every tagged release. All items must pass before
pushing a version tag.

---

## 1.0 candidate

Use clean checkouts of **one full SHA** with release tags. Prepare the
[runner and images](../../tests/release/README.md) and [formal tools](../../.github/scripts/install-formal-tools.sh).
Start in Bash with fresh private output folders. Stop on preflight errors.

```bash
sha=$(git rev-parse HEAD)
check=(python -B tests/release/candidate.py --commit "$sha")
"${check[@]}" --preflight
"${check[@]}" --out ../package --list --only manual  # expect 3 until recorded
# Dispatch the printed package command on a published ref at $sha.
# Start the four soaks on the other host as described below.
"${check[@]}" --out ../local --resume --only contract labs models
"${check[@]}" --out ../package --resume --only package-install
"${check[@]}" --out ../soaks --resume --only soaks  # after copying back
"${check[@]}" --verdict ../local ../package ../soaks
```

The package workflow and [remote soaks](../../tests/release/README.md#return-the-four-soaks)
can overlap local work. Run one 24-hour soak per host at a time (96 hours
on one host), with all [gates](../soaks/soak-acceptance-gates.md). Let the
runner overlap TLC with serial labs. An earlier 79-row rehearsal took 44 minutes
without external receipts. A three-row model trial took 14 seconds for two rows
and 29 seconds to resume the third. Budget 2–4 hours locally with warm caches.

After a stop or environment fix, repeat the same `--resume` line. Keep every
folder and review failed attempts. Require every check, such as **83 of 83**,
and exit 0 from `--verdict`. A subset's exit 0 covers only that subset. Exit 1 means failure,
2 invalid input, 3 incomplete. A new SHA needs fresh folders.

### From the candidate to 1.0.0

1.0.0 may differ from the candidate that passed the soaks only in version
numbers and text. The soaks then count for 1.0.0 and are not repeated. Check
this with bash on the release commit, before the tag:

```bash
rc=v1.0.0-rc.N   # the candidate that the four soaks ran on
old=${rc#v}
paths=(. ':(exclude)*.md' ':(exclude)changelog.d')
git diff --no-renames --name-only "$rc" HEAD -- "${paths[@]}" |
  while IFS= read -r file; do
    cmp -s <(git show "$rc:$file" | sed "s/${old//./\\.}/1.0.0/g") \
      <(git show "HEAD:$file") || echo "changed: $file"
  done
git diff --no-renames --summary "$rc" HEAD -- "${paths[@]}"
```

- [ ] The commands print nothing, not even an error. Otherwise, read every file
      they name: only a published crate's version and explanatory text in
      `docs/reference/v1-stable-surface.json` may have changed.
- [ ] Any other difference, including one in a test, script, workflow, or
      example, needs a new candidate and new soaks.

## Automated (CI)

The core `.github/workflows/ci.yml` and `.github/workflows/interop.yml`
lanes run on qualifying pull requests and main-branch pushes. Both ignore
Markdown-only changes, and interop also ignores the rest of `docs/`. Both also
accept a manual dispatch, which runs the head of the chosen branch or tag with
no path filter. The specialized lanes below have their own trigger semantics:
some are unfiltered, while others are path-scoped. Confirm every lane
applicable to the release diff actually ran before tagging.

- [ ] `cargo fmt --check`
- [ ] `python3 scripts/check-clippy-reasons.py`
- [ ] `python3 scripts/check-v1-stable-surface.py` — stable config fields and
      object shape, native gRPC signatures/messages, CLI paths/JSON contracts,
      role classifications, compatibility floor, and the consecutive-release
      upgrade receipt still match their machine sources.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `just docs` — all workspace libraries, including private items, and
      the `rustbgpd` and `rbgp` binaries in one invocation (warning denial comes from
      `.cargo/config.toml` `build.rustdocflags` — don't set a different
      `RUSTDOCFLAGS` env, it forks the doc-cache fingerprint and forces a
      full workspace re-doc on the next differently-flagged run)
- [ ] **MSRV gate** — `cargo check --workspace --all-targets` at the
      declared `rust-version` (kept in lockstep with the Dockerfile
      builder version)
- [ ] **Gate 8b BUM-filter kernel primitive**
      (`evpn_bum_filter_kernel` job) — runs the netns harness under
      `--cap-add=NET_ADMIN --cap-add=SYS_ADMIN
      --security-opt apparmor=unconfined` against `ubuntu-latest`'s
      6.x kernel
- [ ] **Interop tier** — the PR-gated foundation interop jobs in
      `.github/workflows/interop.yml` (containerlab, against the peer
      images each lab pins, mostly FRR 10.7.1) are green; that workflow is the authoritative job
      set, so check it rather than re-listing M-numbers here.
- [ ] **Public docs contract** — `.github/workflows/public-docs-contract.yml`
      is green. It runs unfiltered on every pull request and main-branch push,
      covering metric consumers and metric release notes, public tracker-ID and
      artifact-home-path hygiene, whole-tree Markdown claims against the code,
      the v1 stable surface, site ingest sources, freshness of the generated capability, leg and lab
      indexes, SIGHUP architecture route coverage, pinned IXP
      Manager docs, release-checklist source paths, and
      performance receipt provenance and freshness. Its `markdown-pinned-tests`
      job runs the Rust tests that read a changed Markdown file, as listed in
      `.github/markdown-test-pins.json`. If other files changed too, the main CI
      lane runs them.
- [ ] **Embedding docs contract** — the `embedding-doc-contract` matrix job in
      `.github/workflows/public-docs-contract.yml` is green. Its
      seconds-cheap Python checks now run unfiltered beside the public-docs
      contract on every pull request and main-branch push. It also names formal
      models that describe a changed function, as a warning.
- [ ] **Published-crate semver contract** — when `crates/wire/`, `crates/fsm/`,
      or `crates/rpki/` changed, `.github/workflows/semver-checks.yml` is green
      for the pull request, and its run for the release tag is green before
      the first `cargo publish`. It is path-scoped on pull requests to those
      crate trees, its tested derivation helper, and its own workflow; it runs
      unfiltered on every `v*` tag push, and a manual dispatch gives the same
      result at the release commit before the tag exists. The exact RPKI
      `0.1.0` first-publish exception applies only while crates.io returns 404
      for the name and becomes an ordinary registry baseline automatically
      once that normal release is visible.
- [ ] **IXP Manager / Bird's Eye contract** — when the IXP Manager,
      Bird's Eye, renderer, adapter, or interop-doc surface changed, or the
      daemon surface the oracle builds against changed (`proto/`,
      `crates/api/`, `crates/policy/`, `crates/cli/`, or `src/config/`),
      `.github/workflows/ixp-compat.yml` ran and is green. It is path-scoped on
      pull requests and main-branch pushes and also supports manual dispatch,
      so confirm the applicable run instead of assuming a green tag build
      covered it.

## Documentation hygiene

Before tagging, skim the release and tracking docs for the low-conflict
convention in `CONTRIBUTING.md`:

- [ ] `CHANGELOG.md` `[Unreleased]` entries and the pending `changelog.d/`
      fragments are in the right subsections and read as compact per-PR
      entries rather than broad rewrites of older shipped text.
- [ ] `docs/project/roadmap.md` has one row or checkbox per remaining concern; shipped
      slices say what landed and what remains.
- [ ] The maintained
      [EVPN standards tail](roadmap.md#evpn-standards-tail)
      table in `docs/project/roadmap.md` reflects shipped and remaining
      work row by row. `docs/project/evpn-enablement.md` and
      `docs/how-to/evpn-alpha-soak.md` are historical records: leave their gate
      narratives frozen.
- [ ] New config knobs follow
      [`docs/how-to/config-knob-contributor-guide.md`](../how-to/config-knob-contributor-guide.md):
      schema, validation, reload matrix, runtime consumption, persistence,
      docs, and tests all move together.
- [ ] Process-only documentation changes intentionally omit CHANGELOG entries
      unless they affect users or operators.
- [ ] Re-fetch the IANA BGP Path Attributes CSV and compare it with the snapshot
      digest and census, following the
      [refresh procedure](../reference/path-attribute-registry.md#provenance-and-refresh).
- [ ] Every front-door performance claim inventoried in
      [`docs/perf/receipt-provenance.json`](../perf/receipt-provenance.json) — in
      `docs/perf/README.md`, `docs/benchmarks.md`, `docs/explanation/comparison.md`, or
      `docs/explanation/ixp-evaluation.md` — cites a receipt measured within the last three
      releases, or carries an explicit measured-on date in the claim text
      (e.g. "measured 2026-07-03"). Older numbers stay quotable with their
      date. The public-docs contract fails on any receipt link in those curated
      headline blocks that differs from the manifest and on broken commit/tag
      provenance; a stale claim without its date is reported as an advisory.
      Dating it is good practice, not a release gate. The manifest does not
      catalog the whole performance corpus; the checker's sorted
      zero-inbound-link inventory covers all top-level receipts as an advisory
      so discoverability is not conflated with measurement validity.
- [ ] Cross-daemon performance claims name each comparator release and its
      release date. If a newer comparator release exists at review time,
      either refresh the affected cells or disclose the newer release beside
      the dated historical result.

## Flagship operating proof

Qualify the selected release candidate with the full 24-hour route-server
management-load soak. Any release may instead ship on its per-change
regression tests and main CI, provided the
[roadmap](roadmap.md#post-v051-stabilization-path) records that no flagship
receipt covers it; the 24-hour soak remains the qualification for a flagship
operating claim. v0.70.0 shipped on the
[2026-09-12 run](../soaks/soak-rs-flagship-24h-2026-09-12.md), which failed
only the `management_cadence` gate on a pre-release commit; its receipt records
that release relationship. The
[2026-09-14 run](../soaks/soak-rs-flagship-24h-2026-09-14.md) then qualified
the v0.70.0 release commit: it passes every gate under the current
reload-window cadence rule on reanalysis, and its original on-host verdict
failed only the superseded zero-miss cadence rule. The
[2026-09-21 run](../soaks/soak-rs-flagship-24h-2026-09-21.md) qualified the
v0.71.0 tag on its on-host verdict, every gate passing. The
[2026-09-24 run](../soaks/soak-rs-flagship-24h-2026-09-24.md) on the v0.72.0
tag failed management correctness on one expired `policy stats` read. The
[2026-09-26 run](../soaks/soak-rs-flagship-24h-2026-09-26.md) on untagged
main `292c32b39` passed every gate; it covers that SHA and qualifies no tag.
The [2026-09-29 run](../soaks/soak-rs-flagship-24h-2026-09-29.md) on the
v0.73.0 tag failed the doctor and management-correctness gates on one
`rbgp doctor` result. The
[2026-10-04 run](../soaks/soak-rs-flagship-24h-2026-10-04.md) qualified the
v0.74.0 tag on its on-host verdict, every gate passing; the
[2026-10-06 run](../soaks/soak-rs-flagship-24h-2026-10-06.md) qualified the
v0.75.0 tag and the [2026-10-11 run](../soaks/soak-rs-flagship-24h-2026-10-11.md) the
v0.76.0 tag the same way. The
[2026-10-26 run](../soaks/soak-rs-flagship-24h-2026-10-26.md) on the v0.80.1
tag passes,
[rescored under the split management gate](../soaks/soak-rs-flagship-24h-2026-10-26.md#amendment-2026-10-26-rescored-under-the-split-management-gate)
with 1 tolerated availability miss during a reload. The
[2026-11-01 run](../soaks/soak-rs-flagship-24h-2026-11-01.md) qualified the
v0.81.0 tag on its on-host verdict, every gate passing. The
[2026-11-08 run](../soaks/soak-rs-flagship-24h-2026-11-08.md) qualified the
v0.82.0 tag on its on-host verdict, every gate passing with 1 tolerated
availability miss during a reload. The
[2026-12-20 run](../soaks/soak-rs-flagship-24h-2026-12-20.md) on untagged
main `aa38905a8` passed every gate with no management availability miss; it
does not cover the v0.88.0 release tag, which adds one runtime fix after that
commit and has a separate one-hour run in the same receipt. Use the
[runner procedure](../../tests/soak/README.md) and its
[precommitted gates](../soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes).

- [ ] Integrate the accepted runtime and harness changes, verify applicable
      main checks, and exercise reloads and peer trips in a short shakedown
      before committing to the 24-hour run. A smoke is not endurance proof.
- [ ] Pin and retain the candidate source identity, executable hashes,
      workload, sampling interval, analyzer revision, and gate thresholds.
      Later runtime or dependency changes require candidate qualification
      again; an older daemon's passing receipt does not transfer automatically.
- [ ] Require a completed 24-hour run and every applicable gate to pass.
      Isolated readiness breaches stay in the report but do not automatically
      block release under the agreed consecutive-failure policy. Missing
      observations still fail, and management correctness remains zero-failure.
- [ ] Review readiness status/latency counts and any retained timing metrics
      with their documented limits. A passing gate is not evidence that every
      latency spike's cause was fixed; unresolved investigation can remain
      tracked without imposing an undocumented zero-breach gate after the run.
- [ ] Archive the original evidence and verdict with the
      [receipt template](../soaks/soak-receipt-template.md). Record reanalysis
      separately. Finish release dates and the applicable package/artifact
      checks below only after qualification; a passing soak does not replace them.

## Narrow v1 RS/RR compatibility gate

The project remains public alpha outside the explicit
[`rustbgpd-rs-rr-v1`](../reference/v1-stable-contract.md) inventory. Before tagging:

- [ ] Review every change to `docs/reference/v1-stable-surface.json` as a product
      compatibility decision, not a checksum refresh. No shipped alpha or
      experimental feature becomes stable merely because it exists.
- [ ] Stable protobuf changes are additive; removed numbers/names remain
      reserved. Any changed stable service-signature digest has an explicit
      compatibility review.
- [ ] Stable config changes preserve names, types, effective defaults,
      required-field membership, and unknown-field handling, or carry the
      documented deprecation and migration window. Additive optional siblings
      remain permitted.
- [ ] rpol golden decision compatibility, stable metric names/types/label
      meanings, and stable event/JSON field meanings remain intact.
- [ ] The transaction path remains canonical for live compound mutation.
      SIGHUP wording remains file-driven reconcile with reload-matrix behavior,
      not an atomic compound-mutation guarantee.
- [ ] At least one consecutive-release upgrade fixture is accepted by the new
      release. The latest receipt must end at the workspace release-line anchor
      (`vMAJOR.MINOR.0`), while `baseline_release` must match the exact workspace
      version. Receipts form one contiguous chain of adjacent minor release
      lines from the canonical `v0.50.0` history origin, with an explicit
      transition into a new major; immutable files must still match their source
      git tag. The current workspace target is proven by its parser test before
      tagging; both tags are required once an exercise is historical. Add a new
      receipt for a real migration; do not overwrite older evidence.
- [ ] Inventoried CLI commands preserve their path and command name. Flags,
      positional arguments, defaults, exit behavior, and human output are not
      covered unless separately inventoried.

## gRPC authorization surface (per-release gate)

The `crates/api/src/authz.rs` `METHODS` matrix is the code-level source
of truth for per-method risk tiers (ADR-0064). The matrix tests prove
the matrix and the proto stay in sync and that the counts match the
published inventory — but they **cannot** prove a tier assignment is
*correct*, only that one exists. Tier correctness is a release-review
judgment. Before tagging, for every method added since the last
release:

- [ ] `cargo test -p rustbgpd-api authz` is green — this enforces:
      matrix ↔ `proto/rustbgpd.proto` membership (every RPC covered
      exactly once), `docs/reference/grpc-method-inventory.json` matches the
      matrix, `docs/reference/grpc-method-inventory.md` matches the `.json` in
      both directions, and the per-tier counts match.
- [ ] `docs/reference/grpc-method-inventory.md` was regenerated by hand to match
      the `.json`. Both are fenced to each other by the test above, so a
      forgotten regeneration fails the build instead of drifting
      silently.
- [ ] **No method sits at `read` unless it is pure liveness with zero
      topology / route / policy / state disclosure.** `ControlService.CheckLiveness`
      is the deliberate pure-liveness exception; it occupies this tier.
      Anything else read-only that exposes topology, routes, policy, or state
      belongs at `sensitive_read`. A new method landing at `read` is the most
      likely under-tiering mistake; scrutinize it.
- [ ] **Every event / explain / route-listing surface is
      `sensitive_read`+** — `WatchEvents`, `List*Events`, `Explain*`, `List*Routes`, gNMI `Subscribe`. These
      disclose routing, topology, or decision detail and must never be
      `read`.
- [ ] **Anything that injects into the dataplane/network, mutates
      process-wide or daemon-wide state, or is otherwise high-blast is
      `operator_only`** — route/FlowSpec/EVPN injection, `SetGlobal*`,
      global policy chains, `Shutdown`, `SetGracefulShutdown`.
- [ ] **Dataplane-programming guardrail.** Any *new* RPC that programs
      the kernel dataplane (FIB / VXLAN / FDB / L3VNI / nexthop groups)
      must have its tier **explicitly justified in review** — it must
      not land in `mutating` by inattention. Three methods deliberately
      sit at `Mutating` despite touching the kernel dataplane, each
      guarded by a tier-pin test in `crates/api/src/authz.rs`
      (`EvpnService/ApplyEvpnRuntime` moved to `operator_only` once its
      scope widened past ADR-0063 v1 single-add to deletes, tenant
      teardown, ES rebinding, and `[evpn_core_isolation]`):
      - `RibService/SetFibTable` and `RibService/DeleteFibTable` —
        validated, SIGHUP-serialized, reconciler-acked, persisted
        config-surface mutations that back-fill already-learned routes
        (the unicast sibling of dynamic-neighbor CRUD), *not*
        operator-authored injection.
        **ADR-0074** records this decision and explicitly considered and
        rejected a dedicated `dataplane_mutating` tier (no ADR-0064 role
        maps to it; `operator_only` would over-grant FIB automation). If
        their scope widens past back-filling learned routes, re-evaluate
        via an ADR-0074 update — not the pin.
      - `EvpnService/ClearDuplicateMacQuarantine` — clearing a quarantined
        key allows the EVPN dataplane supervisor to re-project remote-MAC
        intent and the reconciler to reinstall FDB entries (the same
        indirect pattern as `SetFibTable`). It stays `Mutating` because
        it is a restorative, per-key clear rather than operator-authored
        injection.

      For any *fourth* such method, start from ADR-0074's split: a
      validated, persisted config surface that directs already-learned
      routes may still fit `mutating`; operator-authored injection is
      `operator_only`. Reach for a dedicated `dataplane_mutating` tier
      (captured in an ADR) only if a real case falls cleanly between
      those two.
- [ ] **Tier ↔ role boundary is intentional** — recall
      `Observer ≤ sensitive_read`, `Automation ≤ mutating`,
      `Operator ≤ operator_only`. Ask: should the Automation role be
      able to call this new method unattended? If not, it is not
      `mutating`.

## Manual smoke tests

Run these from a clean build of the shipped per-package set, matching
`release.yml`, before tagging:

```bash
cargo build --locked -p rustbgpd -p rustbgpctl -p rs-config-render -p birdwatcher-adapter --release --features rustbgpd/jemalloc
```

Do not use `--workspace`: the scale harnesses are workspace members and
feature unification would build the daemon with `rustbgpd-rib/bench-internals`.
Build binaries and packages in the `release.yml` Rust 1.95 Bullseye container
when the host has a newer glibc; a host build on a newer glibc fails to start
on Debian 12 and Rocky 9. Do not use the Dockerfile builder image: it is based
on Bookworm (glibc 2.36), which is newer than Rocky 9's glibc 2.34.

### Slow config storage

- [ ] Once before release, run the representative boot/member-activation,
      config-persistence/restart, and config-transaction publication tests below
      with a **two-second delay on every `fsync` and `fdatasync`**. This is a
      manual diagnostic, not an additional CI job. Build first so compilation
      does not contribute injected filesystem delays:

```bash
cargo build --locked -p rustbgpctl --bin rbgp
cargo test --locked --no-run \
  --test rs_config_render_member_churn \
  --test config_persistence_lifecycle \
  --test config_publication_fence
for slow_case in \
  rs_config_render_member_churn:real_daemon_md5_member_join_and_leave_through_activate \
  config_persistence_lifecycle:config_persistence_history_rollback_and_commit_confirm_hold_on_the_wire \
  config_publication_fence:transaction_publication_keeps_an_edit_made_during_the_apply
do
  slow_target=${slow_case%%:*}
  slow_test=${slow_case#*:}
  slow_result=0
  strace -f -tt -T -yy -o "slow-$slow_target.trace" \
    -e trace=fsync,fdatasync,bind \
    -e inject=fsync:delay_exit=2000000 \
    -e inject=fdatasync:delay_exit=2000000 \
    cargo test --locked --test "$slow_target" "$slow_test" \
      -- --exact --test-threads=1 >"slow-$slow_target.log" 2>&1 \
    || slow_result=$?
  printf '%s\n' "$slow_result" >"slow-$slow_target.exit"
done
```

Run as a non-root user: the persistence lifecycle target verifies a permission
failure that root bypasses. Keep the trace, test output, exit status, source
commit, and ordinary test results, including failed runs. Each invocation must
run exactly one test; zero matches are invalid. `delay_exit` delays
syscall completion as observed by the process; it does not simulate a power
loss or a failed write.

Compare boot `bind` ordering and config mutation acknowledgements with the
delayed sync calls. A target that fails only under injection needs a tracked
disposition: either production waits on storage in a boot or mutation path,
or the test imposes a wall-clock bound on filesystem work. Record the precise
assertion and syscall timing, check for an existing issue, and file remaining
work. Do not increase a timeout, weaken durability, or rerun until green to
clear this item. A passing run demonstrates only these targets at the stated
delay, not general slow-disk or crash qualification.

### CLI smoke

The minimal example binds BGP port 179, and the daemon exits when the
listener cannot bind on either family — on an unprivileged runner, grant
the freshly built binary `CAP_NET_BIND_SERVICE`
(`sudo setcap cap_net_bind_service=+ep target/release/rustbgpd`) or run
the smoke against a copy of the config with an unprivileged
`listen_port` (>= 1024).

```bash
# Build the shipped packages as release.yml does
cargo build --locked -p rustbgpd -p rustbgpctl -p rs-config-render -p birdwatcher-adapter --release --features rustbgpd/jemalloc

# Start daemon with minimal config
./target/release/rustbgpd examples/minimal/config.toml &
DAEMON_PID=$!
sleep 2

# Verify CLI commands parse and connect
export RUSTBGPD_ADDR=unix:///tmp/rustbgpd/grpc.sock
./target/release/rbgp health
./target/release/rbgp global
./target/release/rbgp neighbor
./target/release/rbgp rib
./target/release/rbgp metrics

kill $DAEMON_PID
```

### Config-init smoke

Every shipped starter — all `--init-config` profiles and every config
under `examples/` — must pass `rustbgpd --check --strict`, exit 0, summary
`config OK`. Shipping a starter that trips our own unpoliced-eBGP warning
teaches the operator who runs it first that the warning is noise. Permit-all
starters stay permit-all; they say so in an explicit chain instead of by
omission.

```bash
# Each built-in profile emits a starter config that passes the strict gate.
for p in lab edge route-server route-reflector; do
  ./target/release/rustbgpd --init-config "$p" > "/tmp/init-$p.toml"
  ./target/release/rustbgpd --check --strict "/tmp/init-$p.toml"  # expect: config OK
done

# Every example config, checked in place so relative `rpol_files` resolve.
for c in examples/*/config.toml; do
  ./target/release/rustbgpd --check --strict "$c"                 # expect: config OK
done

# The compose starter copies the public token to a daemon-owned 0600 file
# before starting; reproduce that copy so the strict check stays clean.
install -D -m 600 tests/fixtures/grpc-test-only-operator.token /tmp/compose-check.token
sed "s#/run/rustbgpd/grpc-test-only-operator.token#/tmp/compose-check.token#" \
  examples/docker-compose/rustbgpd.toml > /tmp/compose-check.toml
./target/release/rustbgpd --check --strict /tmp/compose-check.toml # expect: config OK
rm -f /tmp/compose-check.token /tmp/compose-check.toml

# Guards must exit non-zero:
./target/release/rustbgpd --stdout                              # --stdout without --init-config
./target/release/rustbgpd --init-config lab --check x           # --init-config combined with --check/--diff
./target/release/rustbgpd --strict /tmp/init-lab.toml           # --strict without --check
```

### README demo smoke

Walk the [README demo](../../README.md#try-it-locally) from a clean clone and confirm:

- `docker compose up -d --build` builds and starts both services
- `rbgp summary` shows the FRR session established
- `rbgp top` opens and the sample prefix's best-path explain succeeds
- `docker compose down` stops the demo

### Host quickstart smoke

Walk the [host quickstart](../tutorials/quickstart.md) and confirm:

- the minimal config validates with `--check --strict`
- the daemon creates the UDS socket under `/tmp/rustbgpd`
- `rbgp health`, `global`, and `neighbor` succeed with `RUSTBGPD_ADDR`
- no undocumented prerequisite or manual workaround is needed

### UDS default smoke

With the minimal example still running, verify that the implicit gRPC
socket is under its configured `runtime_state_dir`:

```bash
ls -la /tmp/rustbgpd/grpc.sock   # should exist after daemon start
```

### EVPN Linux netns smoke

On a Linux host with iproute2, `ping`, and namespace privileges
(`CAP_NET_ADMIN` + `CAP_SYS_ADMIN`), run the privileged EVPN Linux
bundle:

```bash
sudo -E env "PATH=$PATH" bash scripts/test-evpn-linux-netns.sh
```

This wrapper runs the gated BUM, single-dst VTEP FDB, L3, FDB-NHG,
and raw `nexthop_raw` netns tests sequentially with
`EVPN_LINUX_NETNS=1`. If prerequisites are missing, it exits before
cargo with the failing `ip netns add` diagnostic.

### Token auth smoke

```bash
set -euo pipefail

AUTH_DIR=$(mktemp -d /tmp/rustbgpd-auth.XXXXXXXX)
(umask 077; echo "test-token-value" > "$AUTH_DIR/token")
cat > "$AUTH_DIR/config.toml" <<EOF
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 1179
runtime_state_dir = "$AUTH_DIR"
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:19179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "$AUTH_DIR/grpc.sock"
token_file = "$AUTH_DIR/token"
principal = "release-smoke-observer"

# Omit explicit enforcement so the smoke exercises the Tier default.
[security.grpc.roles]
"release-smoke-observer" = "observer"
EOF

cleanup_grpc_auth_smoke() {
  if [ -n "${DAEMON_PID:-}" ]; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$AUTH_DIR"
}
trap cleanup_grpc_auth_smoke EXIT

./target/release/rustbgpd --check --strict "$AUTH_DIR/config.toml"
./target/release/rustbgpd "$AUTH_DIR/config.toml" &
DAEMON_PID=$!
sleep 2

# Without token — must fail authentication.
if ./target/release/rbgp -s "unix://$AUTH_DIR/grpc.sock" health \
  >"$AUTH_DIR/unauthenticated.log" 2>&1; then
  echo "unauthenticated health unexpectedly succeeded" >&2
  exit 1
fi
grep -qi "unauthenticated" "$AUTH_DIR/unauthenticated.log"

# With token — health is within the observer role and must succeed.
./target/release/rbgp -s "unix://$AUTH_DIR/grpc.sock" --token-file "$AUTH_DIR/token" health

# The same authenticated observer must be denied the operator-only MRT trigger.
if ./target/release/rbgp -s "unix://$AUTH_DIR/grpc.sock" \
  --token-file "$AUTH_DIR/token" mrt-dump \
  >"$AUTH_DIR/mrt-denied.log" 2>&1; then
  echo "observer mrt-dump unexpectedly succeeded" >&2
  exit 1
fi
grep -qi "permission denied" "$AUTH_DIR/mrt-denied.log"
```

### gRPC authorization audit smoke

When ADR-0064 changes land, capture one request against a test listener and
confirm both audit surfaces move:

```bash
# With the token-auth daemon above still running:
./target/release/rbgp -s "unix://$AUTH_DIR/grpc.sock" \
  --token-file "$AUTH_DIR/token" health

# JSON logs should include "target":"grpc_authz" with path, tier, result, authn,
# max_tier, and principal fields.

# Metrics should expose bounded-label decision counters, with no method path or
# principal labels:
curl -fsS http://127.0.0.1:19179/metrics | grep bgp_grpc_authz_decisions_total

# Cleanup only after the audit smoke has consumed the running daemon.
cleanup_grpc_auth_smoke
trap - EXIT
```

For external audit prep, verify the published inventory is still fenced to the
tiers the daemon enforces. `markdown_inventory_matches_machine_readable_export`
compares the per-service tables and totals of `docs/reference/grpc-method-inventory.md`
against `docs/reference/grpc-method-inventory.json` in both directions, and
`machine_readable_inventory_matches_method_matrix` compares that export against
the `METHODS` matrix, so neither published form can drift from the code without
failing:

```bash
cargo test -p rustbgpd-api authz
```

`docs/adr/0064-threat-model.md` is prose, so the structural inventory tests do
not prove its attacker assumptions or risk rankings. Review its authorization
path and residual-risk claims against the source paths named in its
**Evidence and review focus** section; do not substitute a non-empty-file check
for that review.

### Interop smoke (requires Docker + containerlab)

Run from the repository root with `grpcurl`, `jq`, Python 3 and `curl`
available. Keep the test operator token in `tests/fixtures/` for the labs.

The following source-to-proof map is a release contract, not a summary of the
hosted workflow. `scripts/check_release_checklist_paths.py` validates both the
owner-to-proof assignments and the proof source paths. These owners cross
module boundaries: changing the shared drain primitive requires both drain
proofs, while changing the segment actor requires the DF-election proof and
both drain proofs. The hosted `Kernel Dataplane` workflow's unfiltered manual
dispatch remains the defense-in-depth full sweep.

| Source owner | Required release proofs |
| --- | --- |
| `src/evpn_es_drain.rs` | M66, M67 |
| `src/evpn_es_link_drain.rs` | M67 |
| `src/evpn_segment.rs` | M38, M66, M67 |

| Release proof | Topology | Assertion script |
| --- | --- | --- |
| `M38` | `tests/interop/m38-evpn-df-election.clab.yml` | `tests/interop/scripts/test-m38-evpn-df-election.sh` |
| `M66` | `tests/interop/m66-evpn-es-drain-handover.clab.yml` | `tests/interop/scripts/test-m66-evpn-es-drain-handover.sh` |
| `M67` | `tests/interop/m67-evpn-link-drain-failover.clab.yml` | `tests/interop/scripts/test-m67-evpn-link-drain-failover.sh` |

Run at least one from each category:

```bash
docker build --target dev -t rustbgpd:dev .

# Basic eBGP + RIB
containerlab deploy -t tests/interop/m4-frr.clab.yml
bash tests/interop/scripts/test-m4-frr.sh
containerlab destroy -t tests/interop/m4-frr.clab.yml

# Route server + policy
containerlab deploy -t tests/interop/m13-policy-frr.clab.yml
bash tests/interop/scripts/test-m13-policy-frr.sh
containerlab destroy -t tests/interop/m13-policy-frr.clab.yml

# Graceful Restart
containerlab deploy -t tests/interop/m11-gr-frr.clab.yml
bash tests/interop/scripts/test-m11-gr-frr.sh
containerlab destroy -t tests/interop/m11-gr-frr.clab.yml

# Extended next-hop / IPv6 export path
containerlab deploy -t tests/interop/m18-extnexthop-frr.clab.yml
bash tests/interop/scripts/test-m18-extnexthop-frr.sh
containerlab destroy -t tests/interop/m18-extnexthop-frr.clab.yml
```

If the release touches LLGR capability, negotiation, retained-route lifecycle,
or outbound rewriting (`crates/wire/src/capability.rs`,
`crates/fsm/src/config.rs`, `crates/fsm/src/negotiation.rs`,
`crates/rib/src/manager/graceful_restart.rs`,
`crates/rib/src/manager/peer_lifecycle.rs`,
`crates/rib/src/manager/route_refresh.rs`, or
`crates/transport/src/session/export.rs`), also run:

```bash
containerlab deploy -t tests/interop/m16-llgr-frr.clab.yml
bash tests/interop/scripts/test-m16-llgr-frr.sh
containerlab destroy -t tests/interop/m16-llgr-frr.clab.yml
```

If the release includes EVPN changes (any commit touching
`crates/wire/src/evpn.rs`, `crates/wire/src/pmsi.rs`, EVPN paths in
`crates/rib/src/`, the EVPN gRPC surface, `crates/evpn-linux/src/`,
`crates/evpn/src/`, `src/evpn_ack.rs`, `src/evpn_dataplane.rs`,
`src/evpn_es_drain.rs`, `src/evpn_es_link_drain.rs`, `src/evpn_imet.rs`,
`src/evpn_auto_esi.rs`, `src/evpn_core_isolation.rs`,
`src/evpn_l3_originator.rs`, `src/evpn_originator/`,
`src/evpn_plan_decomposer.rs`, `src/evpn_runtime_converger.rs`,
`src/evpn_segment.rs`, or `src/evpn_svi.rs`), run at least one of M29
(capability sanity) or M30 (real Type 2 reflection). Run M33 (scale) before
any release that claims new performance numbers:

```bash
# Capability sanity — fastest EVPN smoke
containerlab deploy -t tests/interop/m29-evpn-rr-frr.clab.yml
bash tests/interop/scripts/test-m29-evpn-rr-frr.sh
containerlab destroy -t tests/interop/m29-evpn-rr-frr.clab.yml

# Real Type 2 MAC reflection through kernel VXLAN — full RR confidence
containerlab deploy -t tests/interop/m30-evpn-type2-frr.clab.yml
bash tests/interop/scripts/test-m30-evpn-type2-frr.sh
containerlab destroy -t tests/interop/m30-evpn-type2-frr.clab.yml

# Scale + churn (50k Type 2 routes, in-tree load generator)
containerlab deploy -t tests/interop/m33-evpn-scale.clab.yml
bash tests/interop/scripts/test-m33-evpn-scale.sh
containerlab destroy -t tests/interop/m33-evpn-scale.clab.yml --cleanup
```

If the release touches the **VTEP dataplane** (`crates/evpn-linux/`, the
RIB-to-dataplane glue in `src/evpn_dataplane.rs`, or the remote-MAC
projection in `crates/evpn/src/projection.rs`)
or **local-MAC origination** (`crates/evpn/src/origination.rs`,
`src/evpn_originator/`, `src/evpn_imet.rs`,
`crates/wire/src/pmsi.rs`), additionally run M36 (downward, Gate 7b)
and M37 (upward, Gate 7b+1) before tagging. If it touches the
**ADR-0079 adoption/reap sweep** (`crates/evpn-linux/src/reconcile.rs`,
`crates/evpn-linux/src/l3_adoption.rs`, or
`crates/evpn-linux/src/linux/l3_adoption.rs`),
M60 (kill-and-restart FDB adoption sweep) and M61 (kill-and-restart
L3 adoption sweep) run in the hosted `Kernel Dataplane` workflow and
can be reproduced manually the same way. M36 and M37 run in the hosted
`Kernel Dataplane` workflow; manual reproduction still requires
`CAP_NET_ADMIN` or a privileged runner:

```bash
# Build the daemon image (bidirectional VTEP needs CAP_NET_ADMIN)
docker build --target dev -t rustbgpd:dev .

# M36 — Gate 7b downward path: rustbgpd-as-VTEP, FRR-as-originator
containerlab deploy -t tests/interop/m36-evpn-vtep-smoke.clab.yml
bash tests/interop/scripts/test-m36-evpn-vtep-smoke.sh
containerlab destroy -t tests/interop/m36-evpn-vtep-smoke.clab.yml

# M37 — Gate 7b+1 upward path: rustbgpd-as-originator, FRR-as-consumer
# Validates ADR-0055 §1-§6 end-to-end (RTNLGRP_NEIGH classifier,
# Type 2 origination per RFC 7432 §15.1, Type 3 IMET with PMSI Tunnel
# label = raw 24-bit VNI per RFC 8365 §5.1.3, shutdown drain ordering)
containerlab deploy -t tests/interop/m37-evpn-local-origination.clab.yml
bash tests/interop/scripts/test-m37-evpn-local-origination.sh
containerlab destroy -t tests/interop/m37-evpn-local-origination.clab.yml
```

If the release touches **Gate 7b+2** (MAC-with-IP Type 2 via ARP/ND
suppression — `crates/evpn/src/origination_macip.rs`), also run
M37+IP. If the release touches **Gate 8 / 8b** (Type 1/4 origination
in `crates/evpn/src/origination_es.rs`, auto-LACP Type 1 ESI derivation in
`src/evpn_auto_esi.rs`, DF election in
`crates/evpn/src/df_election.rs`, ESI Label / ES-Import RT extcomms,
aliasing in `crates/evpn/src/aliasing.rs`, receive-side mass-withdraw
projection and BUM-port supervision in `src/evpn_dataplane.rs`, or
BUM-port intent/enforcement in `crates/evpn/src/dataplane.rs`,
`src/evpn_segment.rs`,
`crates/evpn-linux/src/bum_filter.rs`,
`crates/evpn-linux/src/enforcement.rs`, or
`crates/evpn-linux/src/reconcile.rs`), run M38
to validate DF election + Type 1/4 origination against a peer running
the same code; the source-to-proof map above adds M66/M67 where the daemon
owner also crosses a drain boundary. If the release touches **Gate 9 /
ADR-0059 / ADR-0087 / ADR-0090** (IP-VRF, Type 5, L3 FIB programming,
overlay-index recursion/origination, aliasing ECMP, or FDB nexthop groups —
including the Type 5 originator in `src/evpn_l3_originator.rs` and the IP-VRF
model in `crates/evpn/src/ip_vrf/`),
run the hosted
`Kernel Dataplane` workflow for M39, M40, M68, M71, and M72 as
appropriate. If it touches
**ADR-0089 VLAN-aware bridge or SVD programming**, also require M70 plus
the `dataplane_vlan_fdb` and `svd_fdb_vni` netns selectors. They can still be
reproduced manually with:

```bash
# M37+IP — Gate 7b+2 MAC-with-IP Type 2 via ARP/ND suppression
containerlab deploy -t tests/interop/m37-evpn-mac-ip-origination.clab.yml
bash tests/interop/scripts/test-m37-evpn-mac-ip-origination.sh
containerlab destroy -t tests/interop/m37-evpn-mac-ip-origination.clab.yml

# M38 — Gate 8 observable DF election with two VTEPs sharing an ESI
containerlab deploy -t tests/interop/m38-evpn-df-election.clab.yml
bash tests/interop/scripts/test-m38-evpn-df-election.sh
containerlab destroy -t tests/interop/m38-evpn-df-election.clab.yml

# M39 — Gate 9 symmetric Interface-less IRB Type 5 datapath
containerlab deploy -t tests/interop/m39-evpn-type5-symmetric-irb.clab.yml
bash tests/interop/scripts/test-m39-evpn-type5-symmetric-irb.sh
containerlab destroy -t tests/interop/m39-evpn-type5-symmetric-irb.clab.yml

# M40 — ADR-0059 aliasing ECMP via FDB nexthop groups
containerlab deploy -t tests/interop/m40-evpn-aliasing-ecmp-frr.clab.yml
bash tests/interop/scripts/test-m40-evpn-aliasing-ecmp-frr.sh
containerlab destroy -t tests/interop/m40-evpn-aliasing-ecmp-frr.clab.yml

# M68 — ADR-0087 GW-IP overlay-index Type 5 consumed by FRR
containerlab deploy -t tests/interop/m68-evpn-type5-gwip-overlay-index-frr.clab.yml
bash tests/interop/scripts/test-m68-evpn-type5-gwip-overlay-index-frr.sh
containerlab destroy -t tests/interop/m68-evpn-type5-gwip-overlay-index-frr.clab.yml

# M70 — ADR-0089 VLAN-aware bridge FDB attribution consumed from FRR
containerlab deploy -t tests/interop/m70-evpn-vlan-aware-bridge-frr.clab.yml
bash tests/interop/scripts/test-m70-evpn-vlan-aware-bridge-frr.sh
containerlab destroy -t tests/interop/m70-evpn-vlan-aware-bridge-frr.clab.yml --cleanup

# M71 — RFC 9136 §4.3 ESI overlay-index Type 5 is not installed
containerlab deploy -t tests/interop/m71-evpn-esi-overlay-type5-receive-gobgp.clab.yml
bash tests/interop/scripts/test-m71-evpn-esi-overlay-type5-receive-gobgp.sh
containerlab destroy -t tests/interop/m71-evpn-esi-overlay-type5-receive-gobgp.clab.yml --cleanup
```

If the release touches **ADR-0140 core isolation**
(`src/evpn_core_isolation.rs`) or all-active forwarding, also confirm M121
(`tests/interop/scripts/test-m121-evpn-all-active-frr.sh`) in the hosted
`Kernel Dataplane` workflow. That job skips its lab steps with a warning when
the runner kernel rejects FRR's VXLAN FDB nexthop entry; a skip is not a pass.

If the release touches **ADR-0061 / ADR-0066 / ADR-0068 general unicast FIB**
(`src/fib.rs`, `src/fib_common.rs`, `src/fib_runtime.rs`,
`src/fib_table_control.rs`, `[[fib_tables]]`, `ListFibRoutes`,
`rbgp rib fib`, ECMP caps, `multipath_relax`, or weighted multipath), run
the hosted `Kernel Dataplane` workflow for the relevant FIB suites: M42 for
base configured-table install, M50 for ECMP, M52 for multipath-relax, and M58
for runtime FIB-table CRUD. Manual reproduction:

```bash
# M42 — ADR-0061 configured-table unicast Linux FIB runtime
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/interop/m42-fib-runtime-frr.clab.yml
bash tests/interop/scripts/test-m42-fib-runtime-frr.sh
containerlab destroy -t tests/interop/m42-fib-runtime-frr.clab.yml

# M50 — ADR-0066 ECMP FIB install
containerlab deploy -t tests/interop/m50-fib-ecmp-frr.clab.yml
bash tests/interop/scripts/test-m50-fib-ecmp-frr.sh
containerlab destroy -t tests/interop/m50-fib-ecmp-frr.clab.yml

# M52 — ADR-0066 multipath-relax
containerlab deploy -t tests/interop/m52-fib-ecmp-relax-frr.clab.yml
bash tests/interop/scripts/test-m52-fib-ecmp-relax-frr.sh
containerlab destroy -t tests/interop/m52-fib-ecmp-relax-frr.clab.yml
```

If the release touches **ADR-0067 BFD** (`crates/bfd`, `src/bfd_runtime.rs`,
the RFC 5882 BGP coupling in `src/peer_manager/bfd.rs`,
`[[bfd_profiles]]`, `[neighbors.bfd]`, `BfdService`, `rbgp bfd`, or BFD
events / coupling), run the hosted `Kernel Dataplane` workflow for M51 and
M108.
Manual reproduction:

```bash
# M51 — single-hop BFD + RFC 5882 coupling against FRR bfdd
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/interop/m51-bfd-frr.clab.yml
bash tests/interop/scripts/test-m51-bfd-frr.sh
containerlab destroy -t tests/interop/m51-bfd-frr.clab.yml

# M108 — multihop BFD over routed loopbacks + RFC 5882 coupling
containerlab deploy -t tests/interop/m108-bfd-multihop-frr.clab.yml
bash tests/interop/scripts/test-m108-bfd-multihop-frr.sh
containerlab destroy -t tests/interop/m108-bfd-multihop-frr.clab.yml --cleanup
```

Also smoke the controller-injection path against a live RR (M30
container is fine):

```bash
# Inject a Type 2 route via gRPC, list it back, withdraw it
RR_ADDR=$(docker inspect clab-m30-evpn-type2-frr-rustbgpd \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'):50051
rr_cli=(./target/release/rbgp -s "$RR_ADDR" --token-file tests/fixtures/grpc-test-only-operator.token)
"${rr_cli[@]}" evpn add-mac-ip \
  --rd 65000:100 --mac 02:00:00:aa:bb:cc \
  --label 100 --next-hop 10.0.0.1
"${rr_cli[@]}" evpn --route-type 2
"${rr_cli[@]}" evpn delete-mac-ip \
  --rd 65000:100 --mac 02:00:00:aa:bb:cc
```

If the release includes RPKI/RTR, FlowSpec, or best-path explain changes:

```bash
# RPKI/RTR cache interop (requires rpki/stayrtr:latest)
containerlab deploy -t tests/interop/m21-rpki-frr.clab.yml
bash tests/interop/scripts/test-m21-rpki-frr.sh
containerlab destroy -t tests/interop/m21-rpki-frr.clab.yml

# FlowSpec injection + distribution
containerlab deploy -t tests/interop/m22-flowspec-frr.clab.yml
bash tests/interop/scripts/test-m22-flowspec-frr.sh
containerlab destroy -t tests/interop/m22-flowspec-frr.clab.yml

# GoBGP peer (requires gobgp:interop image)
docker build -t gobgp:interop -f tests/interop/Dockerfile.gobgp tests/interop/
containerlab deploy -t tests/interop/m23-gobgp.clab.yml
bash tests/interop/scripts/test-m23-gobgp.sh
containerlab destroy -t tests/interop/m23-gobgp.clab.yml
```

### Docker smoke

```bash
docker build --target dev -t rustbgpd:dev .

# Verify shipped binaries are present
docker run --rm --entrypoint sh rustbgpd:dev -c \
  "ls /usr/local/bin/rustbgpd /usr/local/bin/rbgp"

# Verify rbgp parses subcommands
docker run --rm --entrypoint rbgp rustbgpd:dev --help
```

## Release steps

### Daemon release

Before rolling any versions:

- [ ] Create a dedicated `### Upgrade notes` group in the new `CHANGELOG.md`
      release section for consumer- and operator-visible semantic changes.
- [ ] Review the complete `<prev-tag>..HEAD` range for that group.
      `**Operator-visible:**` entries are inputs, not an exhaustive index;
      also capture unmarked changes such as silent semantic reinterpretations
      and removed metric-label series.
- [ ] Preview the release workflow's extracted and reflowed GitHub release body
      and confirm it preserves the `### Upgrade notes` heading and its entries.

1. Assemble the pending release notes, then roll the heading:
   - Run `python3 scripts/assemble-changelog.py` (`just assemble-changelog`).
     It merges every `changelog.d/*.md` fragment into `[Unreleased]` after the
     entries already there, in category order and by file name within a
     category, and deletes the consumed fragments. It refuses a malformed
     fragment or a duplicate bullet by name; fix the fragment and rerun.
     Review the assembled `[Unreleased]` section and commit that result on
     its own before touching the heading. The tagged changelog always
     contains the full notes.
   - Update `CHANGELOG.md` with the new version section (`## [X.Y.Z]`, without
     a leading `v`) and the actual release date in UTC. Leave a fresh, empty
     `[Unreleased]` section above it. `changelog.d/` holds only its README at
     this point; `just gate-release --mode release` fails on any leftover.
2. **Verify changelog completeness**: run `git log <prev-tag>..HEAD --oneline`
   and confirm every user-visible change (features, fixes, interop suites) is
   listed under the new version — not misattributed to a prior release. Check
   that current capability and version claims in README.md and docs/project/roadmap.md
   match the release. Keep the README stability baseline tied to the contract,
   not the latest daemon version; preserve dated historical records. Also
   sweep `(post-vX.Y.Z)` annotations in docs/project/roadmap.md.
3. Bump versions:
   - Root `Cargo.toml`: move `[workspace.package] version` and every
     daemon-line internal `rustbgpd-*` pin in `[workspace.dependencies]` to
     the new workspace version. Keep the independently versioned
     `rustbgpd-wire`, `rustbgpd-fsm`, and `rustbgpd-rpki` pins at the versions
     selected by their own crate manifests and release steps; never align them
     to the daemon workspace bump. Retain both `path` and `version` so
     downstream publish dry-runs resolve from crates.io.
   - Refresh root `Cargo.lock` for the new workspace package versions
     without updating unrelated dependencies, including scale harnesses.
   - Move `docs/reference/v1-stable-surface.json` `baseline_release` with
     the workspace version. For a new release line, append the consecutive
     upgrade exercise using the previous release's immutable fixture and
     the shared `v1_stable_archived_fixtures_parse` test. Keep the README baseline aligned; preserve older exercises.
   - [ ] Confirm each published library crate archive contains regular-file
         `LICENSE-MIT` and `LICENSE-APACHE` entries whose contents match the
         canonical repository-root license texts; the SPDX `MIT OR Apache-2.0`
         metadata remains unchanged.
   - `crates/wire/Cargo.toml`: bump **only** if `crates/wire/src/` changed
     since the last wire publish (see semver rules in the next section).
     Land the wire bump in its **own commit** before the workspace bump so
     the wire publish is reproducible from the commit alone.
4. Run the full checklist above (fmt, clippy `-D warnings`, test, doc
   `-D warnings`, release build)
5. Commit the final release candidate (workspace):
   `chore(release): prepare vX.Y.Z`
6. Run `just gate-release --mode release` on the committed release candidate,
   then push it to `main`: `git push origin main`. The recipe runs the checks
   that otherwise first fail in hosted CI on the release commit, or only after
   the tag: the metric release-note contract, the `changelog.d/` fragment
   assembly (no fragment may remain), a dated `CHANGELOG.md` heading and
   released README wording for every publishable crate, crate README install
   snippets and workspace pins that name the manifest versions, and the root `## [X.Y.Z]`
   section that `release.yml` extracts. Preview the GitHub body with
   `python3 scripts/reflow-release-notes.py --version X.Y.Z < CHANGELOG.md`.
   Above 120,000 characters, the page links to the longer of Fixed and
   Documentation in the tagged changelog instead of printing that section.
   If the body still exceeds the budget, shorten the notes before tagging.
   Without `--mode release` the
   recipe detects a release commit by its empty `[Unreleased]` section with no
   `changelog.d/` fragment pending, and otherwise lists the release-only
   checks it skipped. `--heavy` adds
   `cargo audit`, the release build, and the multi-package publish dry-run.
   If `cargo audit` calls for an urgent bump of a crate published in the last
   three days, use the override in
   [Bumping Dependencies](../../CONTRIBUTING.md#bumping-dependencies).
7. Wait for every applicable gate to pass on that exact final `main` SHA,
   including the `ci.yml` and `interop.yml` push runs and the stable-surface
   and metric release-note checks. `release.yml` repeats the stable-surface
   check on tags, but neither publication workflow checks metric release notes.
   Tag only after those main-push lanes are green.
   - Merge nothing else into `main` until the tag is cut. `ci.yml` and
     `interop.yml` set `cancel-in-progress: true` per ref, so the next push to
     `main` cancels the release commit's unfinished runs and that commit loses
     its heavy-lane coverage. If a lane was canceled while `main` still points
     at the release commit, rerun it with `gh workflow run ci.yml --ref main`
     or `gh workflow run interop.yml --ref main`. A dispatch runs the head of
     the ref and shares the push runs' concurrency group, so dispatch only a
     lane that is no longer running.
   - The tag push in step 8 runs `semver-checks.yml` at the tagged commit.
     When an independently published crate changed and the result is wanted
     before tagging, dispatch it at the release commit:
     `gh workflow run semver-checks.yml --ref main`. Either run must be green
     before the first `cargo publish`.
   - If this cycle touched `.github/workflows/release.yml`, run the
     dispatch dry-run to green in this step, after the workflow change is on
     `main`: `gh workflow run release.yml -f dry_run=true`. Workflow edits
     otherwise meet their first execution on the live tag.
8. Create and push the **annotated** tag only after step 7 is green
   (lightweight tags break the release-history convention here):
   `git tag -a vX.Y.Z -m "vX.Y.Z — <one-line headline>"`, then
   `git push origin vX.Y.Z`.
9. Confirm the annotated tag resolves to the exact main commit whose
   applicable CI, interop, documentation, security, and install-contract
   workflows were already green; those main-only workflows do not rerun for a
   tag. Confirm the tag's `semver-checks.yml` run is green before publishing
   any crate. Then verify both tag-triggered publication workflows pass: **Release
   Binaries** (`release.yml`, including the x86_64 + aarch64 glibc and static
   musl build matrix, artifacts, and GitHub Release) and **Container Image** (`container.yml`,
   including native amd64 + arm64 runtime verification and the GHCR manifest
   push). Both are fail-closed: each gates publication on a
   `verify-tag-version` job (the tag must match `[workspace.package]` version)
   and a `test` matrix (three workspace nextest shards, the allocation test
   binary and workspace doc tests). `release.yml` also checks the shipped
   build features. If you tagged a commit without the version bump, the tag
   build fails and publishes nothing — fix the bump, delete the tag, and
   re-tag.
10. **Verify container image published to GHCR** via `docker/metadata-action`'s
   semver pattern:
   - `ghcr.io/lance0/rustbgpd:X.Y.Z` (exact, immutable)
   - `ghcr.io/lance0/rustbgpd:X.Y` (rolls forward within the minor)
   - `ghcr.io/lance0/rustbgpd:latest` (auto-published for non-prerelease
     tags via the action's default `latest=auto` flavor)

   A [release candidate](#release-candidates) gets the first tag only.

   These **container-image** tags are emitted **without** the `v` prefix —
   `0.45.0`, not `v0.45.0` (`docker/metadata-action` strips it). The **git tag
   stays `vX.Y.Z`** (step 8); only the image tag drops the `v`. The container
   workflow must show both native architecture jobs green and the published
   manifest must contain exactly `linux/amd64` and `linux/arm64`. When
   `.github/workflows/container.yml` changes, dispatch it from `main` with
   `dry_run=true` before the next tag; dispatches build, load, and runtime-check
   both architectures but cannot authenticate to GHCR or publish.
11. **Verify release tarballs and packages** under
    [GitHub Releases](https://github.com/lance0/rustbgpd/releases) — each
    tag should publish version-less `rustbgpd-linux-amd64.tar.gz`,
    `rustbgpd-linux-arm64.tar.gz`, `rustbgpd-linux-amd64-musl.tar.gz`, and
    `rustbgpd-linux-arm64-musl.tar.gz`, per-arch `.deb`/`.rpm` packages for the
    glibc targets, the standalone config schema, the tagged `rustbgpd.proto`
    with its `rustbgpd.proto.sha256`, plus per-arch `checksums-<arch>.txt`
    (`checksums-linux-amd64.txt`, `checksums-linux-arm64.txt`,
    `checksums-linux-amd64-musl.txt`, and `checksums-linux-arm64-musl.txt`).
    Each tarball contains `rustbgpd`, `rbgp`, `rs-config-render`,
    `birdwatcher-adapter`, `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSES.md`,
    and `rustbgpd.schema.json`. The archive's shared assets contain the CLI and
    daemon man pages, shell completions, the BIRD, FRR and GoBGP snapshot
    adapters, the gRPC schema, the route-server and route-reflector starter
    files, `rustbgpd.service`, `rustbgpd@.service`, `rustbgpd-container.service`,
    the opt-in dataplane and unnumbered drop-ins, `share/openrc/rustbgpd`,
    Grafana dashboards, and
    Prometheus alert rules with their tests. The workflow asserts these files
    and the root payload except the schema; the runtime image likewise ships both licenses
    at `/`.
    The version-less filenames are what powers the static
    `releases/latest/download/` URLs in `docs/how-to/deployment.md`; if the
    filenames drift, deployment.md silently breaks for new operators.
    Download one tarball and its checksum manifest, then spot-check only that
    file:

    ```sh
    awk -v file=rustbgpd-linux-amd64.tar.gz '$2 == file || $2 == "./" file { print }' \
      checksums-linux-amd64.txt | sha256sum -c -
    ```

12. **Verify GitHub release notes**: check that the release created by CI has
    accurate notes. The `release` workflow runs `scripts/reflow-release-notes.py`
    on `CHANGELOG.md` and fails before publication if `## [X.Y.Z]` is missing
    or empty. Compare the published body with the pre-tag preview. If GitHub
    shows the auto-generated commit list instead, edit the release body.

After the tag publishes:

13. **Freeze the released stable-role fixtures.** Under a new directory for
    the tag in `tests/fixtures/v1-stable/`, copy the tagged
    `examples/route-server/config.toml` and `hygiene.rpol` into `route-server`,
    and the tagged `config.toml` of `examples/route-reflector/`,
    `examples/rr-evpn-fabric/` and `examples/flowspec-controller/` into
    directories of the same names. No parse test needs adding: the existing
    fixture parse test walks that root, and `scripts/check-v1-stable-surface.py`
    fails until the copies match the tag byte for byte and every role the tag
    carries is present. The next release's consecutive upgrade exercise consumes the
    `route-server` fixture. A patch tag (`vX.Y.Z` with `Z` above 0) skips this
    step and its schema-root-keys manifest, as v0.70.1, v0.70.2 and v0.80.1 did:
    upgrade-exercise endpoints are patch-zero tags, so its archive would only
    duplicate the `vX.Y.0` one.

    In the same commit, freeze the tag's root config-schema manifest beside
    the archived fixture. Derive it from the immutable tag rather than the
    working tree:

    ```sh
    tag=vX.Y.Z
    schema_path=docs/reference/rustbgpd.schema.json
    git show "${tag}:${schema_path}" > /tmp/rustbgpd-tag-schema.json
    schema_sha256=$(sha256sum /tmp/rustbgpd-tag-schema.json | cut -d' ' -f1)
    mkdir -p tests/fixtures/v1-stable-schema-root-keys
    jq --arg source_tag "$tag" --arg schema_path "$schema_path" \
      --arg schema_sha256 "$schema_sha256" \
      '{source_tag:$source_tag,schema_path:$schema_path,
        schema_sha256:$schema_sha256,
        additional_properties:.additionalProperties,
        properties:(.properties|keys)}' /tmp/rustbgpd-tag-schema.json \
      > "tests/fixtures/v1-stable-schema-root-keys/${tag}.json"
    ```

    The `archived_configs_emit_only_released_root_schema_keys` test fails
    until every archived tag from v0.71.0 onward has its manifest. For each
    manifest, it persists that tag's configs from `tests/fixtures/v1-stable/`
    and checks that canonical persistence introduces no root key the tag's
    schema rejects. Semantic round-trip tests cover the rendered values; this
    is not full previous-release schema validation or a downgrade guarantee.

    The same commit also re-blesses the `.rpol` decision corpus, which pins
    every `.rpol` file in the repository, so the new `hygiene.rpol` copy
    fails `corpus_decisions_are_pinned` until its golden records it. The
    corpus lists files with `git ls-files`, so stage the frozen fixture
    directory first:

    ```sh
    git add "tests/fixtures/v1-stable/${tag}/"
    RPOL_DECISION_GOLDEN_BLESS=1 cargo test -p rustbgpd-policy --lib corpus_decisions_are_pinned
    ```

    A golden that is unchanged after blessing means the fixture was not
    staged.

    Review `crates/policy/src/rpol/decision_corpus.golden` before committing.
    The diff must be exactly the header's program count rising by one, with
    the case count unchanged, and one new alias line,
    `tests/fixtures/v1-stable/<tag>/route-server/hygiene.rpol = examples/route-server/hygiene.rpol`.
    Any other line is a real decision change, not a freeze artifact: do not
    commit it as part of the freeze.

14. **Refresh the copyable install and deploy examples.** In
    `docs/how-to/deployment.md`, move the pinned installer (`--tag vX.Y.Z`),
    tarball (`releases/download/vX.Y.Z/`), and container image
    (`ghcr.io/lance0/rustbgpd:X.Y.Z`) examples to the new tag. Verify them
    against the published release before committing: every asset name they
    use appears in `gh release view vX.Y.Z --json assets`;
    `sh packaging/install.sh --tag vX.Y.Z --download-only <new-dir>` exits 0;
    `sh packaging/install.sh --tag vX.Y.Z --prefix <new-prefix>` exits 0 and
    `<new-prefix>/rbgp --version` reports `X.Y.Z` (the tarball extracts flat,
    with no `bin/`; the prefix must be absent or empty); and
    `docker buildx imagetools inspect ghcr.io/lance0/rustbgpd:X.Y.Z` lists
    `linux/amd64` and `linux/arm64`. Leave dated and historical examples
    unchanged.

### Release candidates

A tag with a prerelease part, `vX.Y.Z-rc.N`, publishes a build that testers
can pin. It never becomes "latest": GitHub marks the release as a prerelease,
the image gets only its full version tag, `install.sh` without `--tag` keeps
installing the last stable release, and rbgp.rs is not notified. Number
candidates `rc.1`, `rc.2`, and so on; the packages carry the version as
`X.Y.Z~rc.N`, which dpkg and rpm sort before `X.Y.Z`.

Follow the steps above with `X.Y.Z-rc.N` as the version, with these
differences:

- **Version edits (step 3).** The workspace version, the daemon-line pins,
  `Cargo.lock` and `baseline_release` all name the candidate. The candidate of
  a new release line already appends the upgrade exercise, with the final
  `vX.Y.0` tag as `to_release`: the stable-surface check counts a candidate as
  a step toward that release and does not ask for its tag yet. Leave the
  README baseline at the last stable release.
- **Changelog (step 1).** The candidate has its own dated
  `## [X.Y.Z-rc.N]` section. `release.yml` publishes only the section that
  matches the tag, so for the stable release merge the candidate sections into
  `## [X.Y.Z]`; its notes then cover everything since the last stable release.
  The metric release-note check does the same: it ignores candidate tags.
- **Library crates.** Their manifests, changelogs and dated headings stay as
  they are for the stable release; the candidate does not publish them, and
  `just gate-release --mode release` defers the dated-heading and released
  README wording checks until the workspace version has no prerelease part.
- **After the tag.** Skip steps 13 and 14, and publish the library crates with
  the stable release. Confirm that "latest" did not move:

  ```sh
  gh api repos/lance0/rustbgpd/releases/latest --jq .tag_name   # last stable tag
  gh release view vX.Y.Z-rc.N --json isPrerelease               # true
  docker buildx imagetools inspect ghcr.io/lance0/rustbgpd:X.Y.Z-rc.N
  docker buildx imagetools inspect ghcr.io/lance0/rustbgpd:latest   # old digest
  ```

- **Tell testers which installer to use.** Installers released before
  candidates were supported refuse the tag, so point to
  [the candidate's own installer](../how-to/deployment.md#release-candidates).

The stable release needs its own version commit and tag: both publication
workflows require the tag to equal the workspace version, so a candidate commit
cannot be tagged again as `vX.Y.Z`.

### Published-crate version edits

Each crate's manifest is the one source for its version. A crate release
makes these edits, all in the release commit, and nothing after publishing:

1. `version` in the crate's `Cargo.toml`, its root
   `[workspace.dependencies]` pin, and the root `Cargo.lock`.
2. The install snippet under `## Usage` in the crate README. When the wire
   version changes, also the `rustbgpd-wire` line in `crates/rpki/README.md`.
   The README is packaged with the crate and is its crates.io landing page,
   so it names the version about to publish. The crate's lines in the
   `docs/reference/embedding.md` §3 examples also move, so those examples stay
   one coordinated set.
3. A dated heading and entries in the crate's `CHANGELOG.md`. For a
   breaking wire line, update the pairing sentence under `## Compatibility` in
   the wire, FSM and RPKI READMEs.
4. A `rustbgpd-<crate>` entry in the repository-level release notes, through
   a `changelog.d/` fragment.

`just gate-release` fails while any dependency snippet in a crate README or the
embedding guide, or a root workspace pin, names a publishable crate at a
version other than that crate's manifest version, when a README `## Usage`
block or embedding §3 example loses one of its required dependency lines, or
when a publishable crate has no workspace pin. `--mode release` also rejects any form of "prepare"
left in a crate README; a version written while staging must read as released
before the release commit. Past `CHANGELOG.md` sections keep their wording.

For a coordinated wire compatibility-line change, validate all three
packages together before publishing:

```bash
cargo publish --locked --dry-run --all-features \
  -p rustbgpd-wire -p rustbgpd-fsm -p rustbgpd-rpki
```

Cargo's multi-package dry-run verifies the normalized packages against a
temporary local registry, so FSM and RPKI can resolve the new wire version
without uploading it. A version that is already on crates.io produces only a
warning in a dry run. Actual publication still follows wire, then FSM and RPKI;
an individual dependent-only package or dry-run needs the new wire version in
the registry. For the first 3 days after the wire publish, prefix each
individual FSM or RPKI `cargo publish` command, dry run included, with
`CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`; otherwise the publish-age
window in `.cargo/config.toml` refuses the new wire version.
Run these checks from the final committed source.

### rustbgpd-wire crate release

The wire crate has its own version in `crates/wire/Cargo.toml`, decoupled
from the daemon workspace version. Only publish when the wire crate itself
changed.

1. **Did `crates/wire/` change since the last wire publish?**
   - If no: skip. Do not publish a no-op release.
   - If yes: continue.
2. Decide semver bump (see below). The `semver-checks` workflow already
   compared the crate against its latest crates.io release on the PR, so a
   bump it reported as required is not optional.
3. Make the [published-crate version edits](#published-crate-version-edits).
   Keep the wire publish ahead of dependent FSM or RPKI releases when moving
   to a new wire line.
4. Review the rest of the crate README.
5. Run `cargo package --locked -p rustbgpd-wire --list` and inspect the exact
   package inventory and normalized manifest.
6. `cargo publish --locked -p rustbgpd-wire --dry-run`
7. `cargo publish --locked -p rustbgpd-wire`

**Wire crate semver:**
- **Patch (`0.x.Y`)**: backward-compatible fixes and additions, including new
  message types, attributes, and helper methods protected by the public API
  boundary; docs/test improvements
- **Minor (`0.X.0`)**: breaking API or decode-behavior changes, including
  changed method signatures and incompatible enum or struct shapes

### rustbgpd-fsm crate release

The FSM crate has its own version in `crates/fsm/Cargo.toml`, decoupled from
the daemon workspace version. Only publish when the pure FSM API or docs change;
do not force an FSM release for every daemon tag.

1. **Did `crates/fsm/` or its public examples/docs change since the last
   `rustbgpd-fsm` publish?**
   - If no: skip. Do not publish a no-op release.
   - If yes: continue.
2. Decide semver bump:
   - **Patch (`0.x.Y`)**: backward-compatible fixes and additions, including
     events, actions, helpers, new public types, and fields on an existing
     `#[non_exhaustive]` config struct when its constructor preserves the prior
     defaults; docs/test improvements.
   - **Minor (`0.X.0`)**: breaking changes such as changed method signatures,
     removed variants, or enum/struct shape changes not protected by
     `#[non_exhaustive]`. An incompatible `rustbgpd-wire` dependency move also
     requires an FSM minor bump because wire types appear in the public FSM API.
   The `semver-checks` workflow applies the same crates.io comparison to this
   crate on the PR.
3. Make the [published-crate version edits](#published-crate-version-edits).
   When the wire line also moves, publish wire first so the FSM package can
   resolve it.
4. Review the rest of the crate README; it has no install snippet.
5. Run `cargo package --locked -p rustbgpd-fsm --list` and inspect the exact
   package inventory and normalized manifest.
6. `cargo publish --locked -p rustbgpd-fsm --dry-run`. When this release moves
   to a new wire line, a resolver failure is expected until that wire version
   is registry-visible; do not weaken verification with `--no-verify`.
7. `cargo publish --locked -p rustbgpd-fsm`

### rustbgpd-rpki crate release

The RPKI crate has its own version in `crates/rpki/Cargo.toml`, decoupled from
the daemon workspace version. Its synchronous table API and asynchronous RTR
client share one public compatibility boundary.

1. **Did `crates/rpki/` or its public examples/docs change since the last
   `rustbgpd-rpki` publish?**
   - If no: skip. Do not publish a no-op release.
   - If yes: continue.
2. Decide semver bump:
   - **Patch**: backward-compatible fixes, docs/test improvements, or additive
     public API after the first release within the current `0.x`
     compatibility line.
   - **Minor**: removed/changed public items, incompatible enum or struct shape
     changes, or an incompatible `rustbgpd-wire` dependency move because wire
     types appear in public RPKI method signatures.
   The `semver-checks` workflow compares every registry-visible release with
   its latest normal crates.io baseline.
3. Make the [published-crate version edits](#published-crate-version-edits).
4. Review the rest of the crate README.
5. Run `cargo package --locked -p rustbgpd-rpki --list`; inspect the exact
   package inventory and normalized manifest. Normal dependencies must resolve
   from crates.io with no path-only edge.
6. Run `cargo publish --locked -p rustbgpd-rpki --dry-run`. When moving
   to a new wire line, a resolver failure is expected until that wire version
   is registry-visible; do not weaken verification with `--no-verify`.
7. `cargo publish --locked -p rustbgpd-rpki`

The semver workflow retains a historical first-publish exception for exactly
`rustbgpd-rpki 0.1.0` while crates.io returns 404 for its name. Published RPKI
releases use the ordinary registry baseline; the exception does not apply to
subsequent releases.
