# The Settlement Watchdog

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Operator reference and runbook for the runtime-config settlement
watchdog: the mechanism by which the daemon deliberately exits with
status 70 when it cannot prove that a persisted config mutation
settled. The decision record is
[ADR-0127](../adr/0127-config-transaction-settlement-watchdog.md); the
authoritative implementation is
`crates/api/src/runtime_config_settlement.rs` and the per-owner wiring
around it. If this page and the code disagree, the code is right —
file an issue.

If you are here because the daemon just exited 70, skip to
[the runbook](#runbook-the-daemon-exited-70--what-now).

---

## Why the daemon deliberately exits

Every persisted runtime-config mutation — a config transaction, a
neighbor add, a policy edit, a SIGHUP reload — runs as one daemon-wide
operation under one shared coordinator
([ADR-0076](../adr/0076-config-transaction-model.md)), and the mutation
itself is shielded from caller cancellation
([ADR-0080](../adr/0080-cancellation-shielded-runtime-applies.md)): a
client that disconnects or times out cannot abort a half-applied
change. That shielding is what makes mutations safe, but it creates a
liveness obligation. After taking ownership, the executor awaits actor
replies, persistence acknowledgements, rollback acknowledgements. If
one of those replies is lost, nothing else in the daemon can take the
coordinator back: the config plane is wedged while the process keeps
reporting healthy.

The watchdog closes that gap with a deliberately blunt contract: an
owned mutation either **proves** it settled — success, a proven
no-effect rejection, or a fully acknowledged rollback — or the daemon
**fences** (readiness fails, new mutations are rejected) and exits
with status 70 so the supervisor restarts it. The daemon never guesses
which side of an unacknowledged mutation completed. The restarted
process reconstructs authority from durable state — the atomically
published config file and, for commit-confirmed transactions, the
config-adjacent locator — which is the one thing that can decide.

An EVPN SIGHUP converge failure whose rollback is fully acknowledged leaves
its committed EVPN model authoritative. With no other reload effect,
the reload settles as `rejected_no_effect` and releases mutation admission. When
independent reload changes are accepted, the reload retains those changes and
reports `known_partial`. An unacknowledged effect, failed rollback, or earlier committed
step in a decomposed EVPN apply still requires SIGHUP recovery fencing.

Exit 70 is therefore not a crash. It is the daemon concluding that a
restart under supervision is the only trustworthy way forward, and
arranging for that restart to be safe.

## What operations are owned

Six owner families take the coordinator and are covered by the
watchdog:

| Family | Operations |
|---|---|
| Config transactions | Unary and streamed `ApplyConfigTransaction`, `RollbackConfigTransaction`, `ConfirmConfigTransaction`, `AbortConfigTransaction`, the timeout auto-revert, and gNMI `Set` (ordinary, commit-confirmed, confirm, cancel, set-rollback-duration) |
| SIGHUP reload | The whole reload, from post-acquire validation through peer reconciliation, config-bridge/persister adoption, tracing, and gNMI dial-out acknowledgement |
| Neighbors | Static and dynamic neighbor Add/Delete, explicit neighbor Enable, and source-local dampening capacity Disable |
| FIB tables | `SetFibTable`, `DeleteFibTable` |
| Peer groups | Group Set/Delete and neighbor membership Set/Clear |
| Policy | Policy and neighbor-set Set/Delete, global import/export chain Set/Clear, per-neighbor import/export chain Set/Clear |

Read-only operations — Plan, Status, History, Get, List, and rollback preview —
never register mutation ownership and are outside the watchdog. Rollback preview
briefly takes the coordinator to capture a bounded retained history payload,
then releases it before source loading or planning. Its actor-entry check also
acquires nonblockingly and releases immediately; a busy or closed coordinator
returns retryable `UNAVAILABLE`. Neither read acquisition spans an actor wait.
The shutdown/warm-checkpoint coordinator acquisition is a fence, not a mutation
owner.

## Two clocks: acquisition and settlement

Two separate bounds apply, and they mean very different things:

- **Pre-ownership (10 minutes, config-transaction RPCs).** Unary and
  streamed `ApplyConfigTransaction`, `ConfirmConfigTransaction`,
  `AbortConfigTransaction`, `RollbackConfigTransaction`, and gNMI `Set`
  each wait at most ten minutes to acquire the coordinator. Expiry
  returns `DEADLINE_EXCEEDED` (`UNAVAILABLE` for gNMI `Set`) with a
  message that coordinator ownership was not acquired and the
  operation did not begin — a clean rejection with **no daemon
  effect**. Nothing was mutated; retry once the current owner settles.
  The confirm-window auto-revert has no caller to reject, so it never
  gives up its place in the queue: once it is ten minutes past its
  deadline it logs `confirmed config transaction auto-revert is
  overdue: waiting for the runtime-config coordinator`, repeated every
  ten minutes until it acquires. SIGHUP and the
  neighbor/FIB/peer-group/policy RPCs have no pre-ownership timeout
  and queue until the coordinator frees.
- **Post-ownership (30 minutes + 5 seconds, every owner).** The moment
  an operation acquires the coordinator, one fixed, non-resettable
  30-minute settlement budget arms. An owner that cannot prove
  settlement by then is recovery-fenced, and the process exits 70
  after a five-second grace. The grace exists solely to propagate the
  fence (fail readiness, close mutation admission) and emit one
  bounded diagnostic — it is not a rollback window.

From the moment an Apply begins waiting for the coordinator, consuming
both bounds in sequence therefore takes 40 minutes 5 seconds to reach
fail-stop, without anything being wrong with the watchdog itself. For
a streamed apply, the candidate upload and the response wait share the
stream's 30-minute total timeout. Because the coordinator wait begins
at handoff, the full RPC-start-to-fail-stop worst case is about
70 minutes 5 seconds.

### What coordinated shutdown bounds

The shutdown waiter bounds only the owned-settlement decision. A live owner
has 30 minutes to prove settlement. At expiry the watchdog retains ownership,
uses the configured five-second recovery-fence grace to close admission and
publish the diagnostic, then exits 70. That path does not advance to BGP Cease.
A clean settlement instead disarms the fatal boundary and lets coordinated
teardown continue.

Only an owner gets that wait. If the coordinator permit is still held once no
owner is registered, the holder is outside the watchdog. This includes the
brief rollback-preview read acquisitions; `ListFibTables` does not hold the
permit. Shutdown gives such a holder five seconds before logging an error,
skipping the warm checkpoint, and continuing. No
mutation can start behind that abandoned wait: an operation that obtains the
permit only after shutdown has begun is refused as `UNAVAILABLE` (`runtime
config coordinator is closed`; a SIGHUP reload is rejected with no effect)
before it runs, and an owner that is already registered sends shutdown back to
the watchdog wait instead of being abandoned. A further SIGINT or SIGTERM ends
the five-second wait early and skips the later waits that have no deadline.

A further SIGINT or SIGTERM while an owner is registered does not skip that
owner either; it **accelerates the fail-stop**. The daemon fences the owner as
`operator_forced` at once and takes exactly the path budget expiry would have
taken: readiness turns red, the diagnostic is published, and the process exits
70 after the five-second grace, with the owner's journal and pending
transaction state left on disk for the next start. Reusing that path is a
deliberate choice, and it has a visible cost: an operator who sends the
second signal to stop the daemon *now* still waits out the five-second
recovery-fence grace, because the escalation publishes the same readiness,
diagnostic, and fatal boundary the watchdog would. Consistency with the
watchdog path is worth those five seconds; `SIGKILL` remains the way to skip
them, at the price of the diagnostic. "Further" means any termination signal
after coordinated shutdown began, so the first signal after a `Shutdown` RPC
escalates too. Signal-versus-owner races have one
outcome each: an owner that settles first is left settled and the drain
continues (no fence, no exit 70); a signal that lands first wins the fence
and the owner's later settlement attempt loses; an operation that registers
only after the signal is refused by the shutdown gate before it runs, never
fenced. An accelerated fail-stop is not a rollback and not a graceful
teardown: the mutation was abandoned mid-flight, nothing beyond the owner's
own journaling is recorded, peers are not sent a Cease, and the exit status
is 70, not 0. Boot decides from durable state exactly as after the watchdog
path, so the recovery runbook below applies unchanged. Without an owner, a
further signal keeps its "stop waiting" meaning and the exit status is
unchanged.

After clean settlement, the explicit pre-Cease stages have these sequential
ceilings:

- warm-checkpoint capture and publication: 30 seconds;
- restart-marker publication or removal: 5 seconds;
- acquiring the EVPN runtime-apply fence when the checkpoint did not retain it:
  10 seconds;
- waiting for the RIB's `BeginClose` acknowledgement: 5 seconds; and
- local-MAC, SVI-MAC, L3, and segment actor-drain waits: 5 seconds each.

Those caps can account for 70 seconds of main-task waiting before IMET
withdrawal begins. After it and before the sessions close, the kept-routes
query (1 second when a restart was prepared), enqueuing `CloseOutbound`
(5 seconds), and renewing the restart marker (5 seconds) can add 11 more
seconds. This is a timing decomposition, not a completion guarantee
or a minimum session hold time: stages may be skipped or finish early, and an
actor that exceeds its wait is detached and can finish after Cease begins. The
subsequent IMET controller mutex, sequential per-VNI RIB channel handoffs and
bounded acknowledgement attempts, and PeerManager shutdown enqueue and
scheduling have no aggregate deadline. Therefore the shipped path has no
finite aggregate upper bound to first Cease.

While an owner is live, the daemon logs a
`runtime config settlement budget warning` at 15, 25, and 29 minutes
elapsed (`remaining` = `15_minutes`, `5_minutes`, `1_minute`). The
warnings never extend or reset the deadline. An owner still running at
15 minutes is already far outside normal latency — see
[the budget rationale](#the-constants-are-fixed-by-design) — so treat
the first warning as the moment to start looking, not the 29-minute
one.

## Waiting on the RIB

A change can wait because the RIB's inbound queue is full. While it waits,
the readiness probe (`/readyz`) and link checks keep working, but other
configuration changes queue behind it, and neighbor listings and other
ordinary reads can time out. The wait itself has no time limit: it ends when
the queue drains, when the RIB task exits, or when the watchdog around the
whole operation ends it.

A shorter pre-check (nominally 500 ms) refuses some export-policy edits
before any effect when the queue is already full; it applies only to edits
that owe an export change, not restores or every edit, and clock time can
exceed 500 ms because probe and link-event service is not counted. After the
first group of peers has moved, the rest of a policy walk has a two-minute
stall check: no completed step for two minutes rolls the change back, or
fences a rollback. The first group has no such check and ends only at the
30-minute settlement limit. An API change for a neighbor, policy or peer-group
has a ten-minute reply limit. A SIGHUP reload also uses that ten-minute reply
limit for its configured-owner publication steps; its policy walk ends at the
30-minute settlement limit and, after the first group, the two-minute stall
check. The ten- and 30-minute fences exit 70 after five seconds.

Ordinary reads can be refused rather than answered while a member's policy
step runs; they stay queued and fail with a deadline error. A forward
peer-group change serves them between members, so listings can still time
out. A single-neighbor hot update can block them throughout its wait.

Wait for the RIB to drain and do not repeat the change; check readiness and
the logs. An accepted change has no manual cancel: if the watchdog fences it,
the daemon exits 70 and the [runbook](#runbook-the-daemon-exited-70--what-now)
decides recovery from durable state. Exit code 70 proves a fail-stop even if
its ERROR line is missing; the fatal clock can exit before logging it.

## The owned phases

Ownership moves through exactly three live phases, advancing
monotonically, and every settlement log line names the current one:

| Phase | Meaning |
|---|---|
| `owned_preflight` | Side-effect-free checks after acquiring the coordinator: re-planning, token comparison, mutation-family validation. Nothing has changed yet. |
| `mutating` | The first reversible runtime or journal mutation has begun. |
| `settling_rollback` | Persistence, finalization, confirmation-state publication, or a compensating rollback is in progress. |

Before any of these, a queued request is in a pre-watchdog
waiting-for-ownership state: validated, but with no coordinator guard
and no mutation authority. A request rejected there — including the
ten-minute Apply acquisition timeout, and every request still queued
when a fail-stop or shutdown closes the coordinator — had no effect.

A live phase terminates through exactly one of two branches: clean
settlement (which releases the coordinator) or recovery fencing (which
retains it until process death). There is no third outcome, and a late
reply arriving after the fence has won cannot reverse it.

## The fence reasons

The fail-stop diagnostic names one `fence_reason`. In plain language:

| `fence_reason` | What happened | What the restart will find |
|---|---|---|
| `budget_expired` | 30 minutes passed without proof of settlement — an actor, persistence, or rollback reply never arrived. | Unknowable from the old process. Durable state decides: whichever config the atomic rename left published is validated and adopted at boot. |
| `executor_lost` | The daemon-owned task running the mutation died (panic, unwind, abort) after taking ownership. Fail-stop advances to five seconds after the loss rather than waiting out the budget. | Same as `budget_expired`: boot decides from durable state. |
| `known_divergence` | The daemon *knows* runtime and durable state diverged and cannot repair it in place: a compensating rollback failed (including a FIB-table restoration after an unpublished candidate), a torn-down session identity cannot be restored, finalization of a durably published candidate failed, or a neighbor, policy, or peer-group change could not be published because the config file was edited while it applied. | Not ambiguous — the on-disk authority is known — but the runtime could not be brought back to match it. The restart rebuilds the runtime from disk. |
| `publication_ambiguous` | A directory sync failed after a rename or removal. For a config rename the daemon adopted the visible file, but its durability is unclear. For journal publication or locator removal the config file may never have changed. | Check the commit-confirm locator and the boot result first. A retained locator triggers verified boot recovery. Otherwise startup validates the config file at the target, old or new, and fails closed if it is invalid. |
| `acknowledgement_lost` | A mutation, persistence, or finalization command was accepted, and the reply proving completion was lost. Done and not-done are indistinguishable. | Either config may be authoritative. Boot decides; verify before re-issuing (see the runbook). |
| `operator_forced` | A further SIGINT or SIGTERM arrived during coordinated shutdown while this owner was still settling; the operator chose not to wait out the budget. Nothing is known about how far the mutation got beyond its phase. | Same as `budget_expired`: boot decides from durable state. The pending transaction, if any, is reverted or adopted on the next start exactly as it would be after a watchdog fail-stop. |

The common rule across all six: no success or clean-failure claim
without proof, no rollback guessing, and after the restart it is the
durable state — not your memory of the RPC's last response — that says
which config is live. `publication_ambiguous` and
`acknowledgement_lost` in particular mean the mutation **may have
completed**; blind re-issue is how you apply a change twice.

Contrast this with everything that does *not* fence: parse failures,
plan rejections, precondition failures, the acquisition timeout, and
any failure before the first mutation are clean rejections — the
daemon keeps running on the old config and an immediate retry is safe.

That includes a config store that stalls before the first mutation. If
the persister does not acknowledge the staged candidate, the owner stops
waiting at its pre-effect deadline: the budget minus the smaller of 30
seconds and a tenth of the budget, so 29.5 minutes by default. The
mutation fails `UNAVAILABLE` with nothing applied, and the late stage is
discarded rather than published. FIB-table CRUD bounds its table read and
its peer-manager staging handoff by the same deadline. Neighbor,
peer-group and policy CRUD bound their peer-manager handoff until the
actor accepts the command. A config transaction bounds its
persistence-slot reservation and, when it replaces FIB tables, its table
read, and peer-group `Set` bounds its read of the existing group.

Once the actor accepts a command, its reply has a fixed 10-minute bound,
counted from acceptance. The bound includes time the command spends queued
behind earlier actor work. If the reply does not arrive in time, the owner
fences as `acknowledgement_lost` and the daemon exits 70 after the
five-second grace. The command may already have taken effect. Fencing keeps
the process from continuing with an unknown outcome, and boot decides from
durable state. The bound covers:

- neighbor Add, Delete and Enable, peer-group, and policy mutations;
- FIB-table Set and Delete, and the FIB-table replacement in a config
  transaction;
- the configured-owner publication steps that open and close a SIGHUP
  reload and a config-transaction apply;
- source-local dampening capacity Disable.

Because the settlement budget is 30 minutes, a command accepted early in an
operation reaches this bound first. Legitimate actor work longer than 10
minutes for one of these commands, such as a policy change on a very large
fleet, therefore fails the daemon rather than waiting out the budget. The
bound is fixed. Other waits after the first runtime effect are bounded only
by the budget.

## The constants are fixed by design

The 30-minute budget, five-second grace, and exit status 70 are fixed
implementation contracts, not config knobs, and the shipped supervisor
values are derived from them:

- **30 minutes is a receipt-based ceiling, not a latency promise.**
  The sealed
  [IRR transactional-apply receipt](../perf/irr-transactional-apply-2026-08.md)
  measured a ~295.6 MB streamed candidate (320 route-server members ×
  183,040 routes) completing end-to-end in at most 208.55 seconds,
  with timeout auto-revert of the same generation completing within
  69.5 seconds. Thirty minutes is roughly 8× the worst measured
  legitimate settlement — an owner that reaches the budget is wedged,
  not slow. One owner is the exception: an export-policy reload that
  changes per-neighbor export policies walks its peers at about one
  full-table RIB pass each and is no longer rolled back on elapsed time,
  so a reload of roughly 1,200 such neighbors at a full table (600 when it
  fails late and is restored) can reach the budget while still making
  progress. See
  [Configuration reload](../reference/operations.md#configuration-reload-sighup).
- **The budget is non-resettable** because a resettable budget is
  defeated by exactly the failure it exists to catch: a livelocked
  owner that keeps emitting signs of life without ever settling would
  extend itself forever. Only proved settlement disarms the clock.
- **The fatal clock is an independent OS thread**, prestarted at
  daemon boot, that does not depend on the Tokio runtime, the mutation
  executor, readiness propagation, logging, metrics, or any lock those
  paths hold. The terminal action is a bare `_exit(70)` — no handlers,
  no unwinding, no allocation — so nothing a wedged owner is stuck on
  can postpone it.
- **`TimeoutStopSec=32min` in the shipped host units** (33 minutes in the container unit) exists so systemd
  never SIGKILLs a legitimately settling transaction: an explicit
  `systemctl stop` on a daemon that owns a mutation waits for
  settlement or the watchdog (30 minutes + 5 seconds), and 32 minutes
  covers that with margin. Making the budget tunable would silently
  break this derivation, which is why it is not a knob.

---

## Runbook: the daemon exited 70 — what now?

**When this is you:** the unit restarted unexpectedly (or is down) and
`systemctl status rustbgpd` shows `code=exited, status=70`.

### 1. Confirm it was a settlement fail-stop

```bash
systemctl status rustbgpd
journalctl -u rustbgpd -g 'settlement' --since -2h
```

Exit code 70 from the daemon is the authoritative signature: in daemon mode no
other path exits 70. The old process normally also logs one ERROR line:

```
runtime config settlement fail-stop armed
```

with fields `operation_id`, `kind`, `phase`, `elapsed_seconds`,
`budget_seconds`, `response_attached`, `terminal="recovery_fenced"`,
`fence_reason`, `reload_step`, `accepted_effect`, and `exit_status=70`.
The settlement observer writes that line, while an independent fatal clock
performs the exit; the clock can end the process before the line is written,
so a missing line does not rule out a fail-stop. Reading the line when
present:

- `kind` names the owner family (`sighup`, `apply`, `confirm`,
  `neighbor_add`, `neighbor_enable`, `dampening_capacity_disable`, `policy_set`, …).
  `phase` names how far it got (`owned_preflight` / `mutating` / `settling_rollback`).
- `fence_reason` is the diagnosis — see
  [the table above](#the-fence-reasons). `elapsed_seconds` near
  1800 with `budget_expired` is a silent wedge (expect the 15/25/29
  minute `runtime config settlement budget warning` lines before it);
  a small `elapsed_seconds` with any other reason is a detected
  ambiguity, fenced within seconds of the failure.
- `response_attached=detached` means no live RPC response waiter
  was attached when the observer prepared the log line — the caller
  had disconnected (including between the fence and log emission), or
  the operation was daemon-initiated (SIGHUP, auto-revert). It does
  not weaken anything; it explains why no client saw an error.
- `operation_id` is a daemon-generated correlation ID, meaningful only
  for matching this process's own log lines.
- For `kind=sighup`, `reload_step` names the compile-time reload bucket
  that returned the typed fenced outcome, and `accepted_effect=true`
  means at least one earlier SIGHUP effect was accepted. gRPC credential
  rotation runs only after the runtime generation is acknowledged, so a
  candidate rejected at preflight or restored after a failure has no
  credential effect. `false`
  means no earlier accepted effect was observed; it does **not** prove
  that the fenced step had no effect, because an acknowledgement-lost
  step remains ambiguous by definition.
  `reload_step=not_recorded` means the budget, executor-loss, or
  operator-forced fence won before a typed SIGHUP bucket was recorded. Other
  operation kinds report `reload_step=not_applicable` and
  `accepted_effect=false`; the bit is not
  meaningful for those kinds.

The diagnostic deliberately carries no config contents, paths, tokens,
confirm IDs, targets, or raw error text. The SIGHUP bucket is a static
classification, never an operator-supplied value.

The Prometheus `RustbgpdRestarted` alert can reveal a sampled change in
`process_start_time_seconds` for the stable rustbgpd scrape target. It covers
the restart after the five-second supervised-recovery gap, but it is not proof
of a settlement fail-stop: planned, manual, package, and crash restarts fire as
well. The registered collector requires readable, usable Linux `/proc` process
data; inaccessible data can omit the family, while unusable boot or stat data
can leave start time zero and prevent the alert from establishing a restart.
Missing samples on either side of the restart or a target-label change can
also miss it, and it expires after the ten-minute lookback. The metric cannot
attribute exit 70 or any restart reason; the settlement log above and systemd
remain authoritative.

### 2. Let the restart happen — it is safe by design

The shipped unit restarts the daemon after `RestartSec=5`. Restart is
the *intended* recovery, not a risk to be managed: the process exited
precisely because it could not decide what state it was in, and the
new process does not inherit that ambiguity — it validates the one
atomically published config object on disk and fails closed if that
object is invalid. Do not mask exit 70 as success or suppress its
restart in a supervisor override.

### 3. Check which config authority booted

The mutation that fenced may or may not have landed. Establish which:

- **Commit-confirmed transaction pending?** If a confirmed apply was
  in flight, its durable authority is the config-adjacent locator
  (`<config>.commit-confirm-locator.json` beside your config file;
  format inventory in
  [format-version-namespaces.md](../reference/format-version-namespaces.md)). A
  locator retained across the restart triggers the verified **boot
  revert**: the daemon reverts to the pre-transaction config and says so
  loudly — an ERROR log line and a `!! commit-confirm boot revert` stderr
  banner naming the confirm ID. If you see that banner, your last
  confirmed apply was undone. Usually the unconfirmed candidate is saved
  beside the recorded target for inspection and re-apply, but an
  interrupted undo whose recorded replacement is already at the target
  leaves the config file in place and saves no candidate; the banner says
  so. Check the locator and this boot result before retrying. Without a
  locator, the config file at the target is the boot authority.
- **Ordinary mutation?** Compare the running daemon against what you
  intended:

  ```bash
  rbgp config diff /path/to/intended-candidate.toml
  ```

  Exit 0 means no differences — the fenced mutation completed and the
  candidate is live. Exit 1 means differences remain — it did not
  land (or landed partially in a `known_divergence` case); the diff
  output is exactly what a fresh apply would change. Exit 2 means the
  diff itself failed (for example, the daemon was unreachable) and
  says nothing about the mutation; fix the error and run the diff
  again. This
  re-plan-and-compare step is the supported recovery for an Apply
  whose response was lost; there is no per-operation status record to
  query for ordinary applies. Do not re-issue the mutation until the
  diff tells you it is still needed.

### 4. Know what the restart did to your BGP sessions

A settlement fail-stop calls `_exit(70)`. It closes BGP connections
without sending a NOTIFICATION or writing `gr-restart.toml`. Unless a
[valid marker from an earlier stop](../reference/configuration.md#planned-restart-window)
remains, rustbgpd starts cold. It advertises `R=0`, skips selection
deferral and rebuilds its routes from peers, not from a checkpoint.
It can send End-of-RIB before other neighbors reconnect.

A Graceful Restart helper can keep routes it learned from rustbgpd as
stale across the disconnect. What happens next depends on the family:

- For a control-plane-only family, rustbgpd sets the Forwarding State
  bit (`F=1`). The helper replaces stale routes as rustbgpd announces
  them again. At End-of-RIB it removes any still stale. If the source
  neighbor has not returned yet, its routes disappear until rustbgpd
  learns and advertises them again.
- For a family rustbgpd installs in the kernel, it advertises `F=0`.
  The helper drops that family's stale routes on reconnect, as it does
  if the new OPEN omits the family.

A helper's timers can expire sooner. Do not count on uninterrupted
routing through a single route server or reflector.

### 5. Decide whether to page

- **One fail-stop, clean restart, authority verified:** an incident to
  understand (pull the fence reason and the owning operation's log
  trail), not an emergency. A lost acknowledgement under extreme load
  or a transient storage error can legitimately produce one.
- **Repeat fail-stops:** the unit allows five starts in ten minutes
  (`StartLimitBurst=5`, `StartLimitIntervalSec=10min`). systemd refuses the
  sixth and leaves the unit **down** with `start-limit-hit`. Automatic
  restarts count, and so do planned starts and restarts, for example during
  an upgrade or rollback. `systemctl start` on a running service does not
  count. Repeated fail-stops hitting this limit are a page.
  A deterministic fault (an unwritable config directory, a broken read-only bind mount, a
  failing disk) will re-fence every attempt; the rate limit exists so
  it cannot flap every five seconds forever. Fix the root cause,
  then:

  ```bash
  sudo systemctl reset-failed rustbgpd
  sudo systemctl start rustbgpd
  ```

  Note the deliberate arithmetic: only fast-failing starts can trip
  the limit. A wedge that consumes its full 30-minute budget can never
  reach five starts in ten minutes — the start limit bounds fast
  deterministic failures, while the watchdog bounds each slow wedge.

### 6. If the daemon is fenced but has not exited yet

Between the fence and the exit (normally five seconds; up to the
budget for an owner that has not yet fenced), the daemon is already
telling you: `/readyz` fails with
`runtime config settlement requires supervised recovery`, and every
new persisted mutation is rejected. There is nothing to rescue — a
fence cannot be reversed in a live process, and settlement commands
from the fenced owner can no longer claim success. Let it exit. An
explicit `systemctl stop` in this window follows the same path and
still ends in exit 70, not a clean shutdown; with a healthy
still-settling owner, `stop` legitimately takes up to the watchdog
deadline — that wait is the daemon refusing to abandon a mutation
mid-flight, and `TimeoutStopSec=32min` is sized for it. If you will
not wait, a further SIGTERM or SIGINT to the process forces the
fail-stop now (`fence_reason="operator_forced"`, exit 70 after the
grace) — see [What coordinated shutdown
bounds](#what-coordinated-shutdown-bounds) for what that does and does
not mean.

---

## The supervisor contract

The shipped unit
([examples/systemd/rustbgpd.service](../../examples/systemd/rustbgpd.service))
encodes the contract, and
`scripts/check_release_install_contract.py` enforces these exact
values at release time:

| Directive | Value | Why |
|---|---|---|
| `Restart` | `on-failure` | Exit 70 must be restartable: the restart *is* the recovery. Exit 0 is reserved for operator-initiated shutdown and does not restart. |
| `RestartSec` | `5` | Prompt retry for transient failures. |
| `StartLimitIntervalSec` / `StartLimitBurst` | `10min` / `5` | Bound repeated fail-stop recovery so a deterministic fault ends in a visibly failed unit instead of an infinite flap. |
| `TimeoutStopSec` | `32min` | An explicit stop waits through the full 30-minute settlement budget plus the 5-second grace; systemd must never SIGKILL a legitimately settling transaction. |

`TimeoutStopSec` is sized for the ordinary first-signal path and does not
change. What the supervisor does after a forced fail-stop depends on how the
stop was requested, and the two cases differ:

- **Raw signals, no systemd stop or restart in flight.** You send SIGTERM or
  SIGINT against a running unit yourself and then send another. Exit 70 is an
  unclean exit code, so `Restart=on-failure` restarts the unit and the
  restart is the recovery, exactly as after a watchdog fail-stop — bounded by
  `StartLimitIntervalSec` / `StartLimitBurst` like any other failure.
- **`systemctl stop`.** systemd does not restart a service whose death is the
  result of its own stop operation, whatever the exit status. A further signal
  during the stop still forces exit 70 and the result is still recorded as a
  failure, but no automatic restart follows: the daemon stays down until you
  start it again.

Either way the persisted transaction is recovered on the next actual start,
never at exit.

Two anti-patterns the release checker also rejects: listing 70 in
`SuccessExitStatus` (masks the failure) or in
`RestartPreventExitStatus` (defeats the recovery). If you maintain
your own unit or another supervisor, carry all four rows; the Docker
equivalent of the stop bound is `--stop-timeout=1920`
([QUICKSTART.md](../tutorials/quickstart.md)). The full unit walkthrough, including
the non-watchdog exit codes (0 operator shutdown, 1 unrecoverable
component failure), is in [deployment.md](deployment.md#systemd).

## SIGHUP under the watchdog

SIGHUP reload is a first-class watchdog owner (`kind=sighup`,
detached), with a few semantics of its own:

- **One reload at a time.** `bgp_sighup_signals_coalesced_total` counts
  SIGHUP notifications the daemon receives during a reload. Several signals
  can arrive as one notification. One follow-up reload re-reads the config
  file for all those notifications once the current reload settles.
  Shutdown discards a pending follow-up.
  SIGHUP has no pre-ownership timeout: it waits for the
  coordinator, so a long-running owned transaction delays it.
- **Preflight rejections stay cheap.** A pending commit-confirm, a
  parse or dataset load failure, an outbound prefix-limit preflight
  rejection on the generation route, a family combination the route classifier rejects
  (`SIGHUP reload route: rejected` in `rustbgpd --diff`) — all
  reject before ownership does any work: clean no-effect, old config
  keeps running, fix and re-signal. The
  [reload matrix](../reference/reload-matrix.md) still governs which fields a
  reload can apply at all.
- **Outbound prefix limits on the generation route.** While the peer
  manager applies a change, each family uses the tighter of its old and
  proposed limits. The RIB opens extra capacity only after acceptance.
  If the manager rejects the change and confirms rollback, the RIB restores
  the old limits and retries prefixes held back by a temporary tightening.
- **Partial convergence depends on the reload route.** On the
  sequential route, a reload that halts at a step failure produces an
  authoritative *known-partial* receipt. A step that fails after the
  listener's inbound MD5/GTSM inventory was replaced first reconciles
  the listener with the partial runtime's inventory - the pre-reload
  set unless an earlier applied step already moved it - through the
  same owned settlement executor. If the reconciliation's reply is
  lost, the outcome is unknown, not a proven failure, and the reload
  fences as `known_divergence`. The peer manager's runtime
  snapshot and the gNMI dial-out targets adopt the partial runtime (the
  steps that applied). The config bridge and persister adopt the full
  candidate as read from disk, so the next gRPC mutation applies to the
  file's contents rather than to the partial runtime, and per-peer
  `log_level` values are reloaded from that candidate too, because they
  are live fields. Then the owner settles and the daemon logs
  `SIGHUP settled with an authoritative partial runtime receipt`. On
  the generation route, a failure restores the prior generation and
  reports a clean rejection (`reload generation failed; the peer
  manager restored the prior generation and the candidate file is left
  for correction`). A lost reply while restoring outbound prefix limits
  fences as `acknowledgement_lost`. A failed listener inventory restore,
  including a lost listener reply, fences as `known_divergence`.
  `rustbgpd --diff` prints which route a candidate
  takes as `SIGHUP reload route`; see
  [configuration reload](../reference/operations.md#configuration-reload-sighup).
  Either way, fix the failing TOML and reload again. Partial and
  restored outcomes are clean — only an *unprovable* outcome fences.
- **Policy state proof gets one bounded retry.** At a settlement-owned policy
  clean-state fence, one missed 100 ms session-state reply is retried at most
  once. All retries in the operation share two seconds of retry time; export,
  import and RIB work between state checks does not use it up. Confirmed
  non-Established state, session-task loss, or exhaustion compensates. The RIB
  side registers an exact reverse-order rollback before Route Refresh: one
  batch per prior chain, then paced restore commands for the peers whose
  restore resyncs a whole table. Only validated ordered receipts clear pending
  debt. The local wait is a stall detector, not a total: it ends two minutes
  after the restore last completed a RIB command, so a slow restore that keeps
  completing commands is waited for, inside the owner's settlement budget. A
  stalled restore stays daemon-owned after that wait, but an unproved repair
  remains `known_divergence` and takes the normal recovery-fence path. A
  rollback Route Refresh that a live session leaves unanswered is retried
  once from whatever remains of the same two seconds; if it still fails,
  routes the candidate import policy accepted may remain, and the rollback
  fences the same way, after the remaining peers have their prior policy
  back. A session ending does not prove its routes are gone. When the
  rollback requires proof of teardown, the RIB must confirm it or the
  rollback fences. Changes that do not require a confirmed state, such as a
  live policy-impact edit or the restore of captured policies, go on to the
  Route Refresh after a missed state reply, and retry an unanswered request
  once from the same two seconds.
- **Restoring an import policy can withdraw retained routes.** If the
  neighbor could have sent routes under the discarded policy, rollback
  queues their withdrawal and logs it. Failure to queue it fences the
  rollback. A live peer must [replay under the restored policy](../reference/reload-matrix.md#import-replay-and-graceful-restart);
  a disconnect before replay finishes withdraws its routes. Routes retained
  before the edit keep their original timers if the peer stayed down.
- **A rollback resets a session it cannot refresh.** When a rollback puts a
  prior import policy back on an Established peer that did not negotiate
  Route Refresh, the routes that peer sent under the candidate policy cannot
  be re-evaluated in place. Once the prior policy is installed on the session,
  the daemon resets that one session (Cease/Administrative Reset, sent as a
  Hard Reset when the peer negotiated it), and the peer resends its routes
  under the prior policy when it reconnects. The daemon waits only for the
  session to accept the reset, at most 500 ms, never for the reconnect; a
  reset the session does not accept fences the same way. This covers a config
  transaction whose candidate could not be published, which then returns
  `INTERNAL` naming the reset peers instead of `FAILED_PRECONDITION`, because
  the peers saw their sessions reset; it also covers the compensation of a
  failed live policy or peer-group edit, and the abort, gNMI cancel or
  timeout auto-revert of a commit-confirmed transaction, which succeeds and
  names the reset peers in its result and status record. A forward edit is
  never answered with a reset: an import change for such a peer is still
  refused before anything is applied, and that includes `config apply`,
  a confirmed apply and a history rollback. Each reset logs a warning with the
  peer and `reason="route_refresh_unsupported"`.
- **A commit-confirmed rollback that fails partway fences.** The abort, cancel
  or auto-revert of a live policy change restores the prior chains and is
  never undone back to the candidate it removes. If a session fails or times
  out partway through that restore, the runtime matches neither config, so
  the owner fences `known_divergence`, the daemon exits 70, and the restart
  boot-reverts from the retained commit-confirm journal. Before, the rollback
  re-applied the prior chains as a forward edit, put the candidate back on
  such a failure, and reported `ABORT_FAILED` or `AUTO_REVERT_FAILED` with the
  candidate still running. The machine status can still show
  `abort_failed` or `auto_revert_failed` while the owner fences; its human
  advice then says supervised recovery is required and a retry or confirm
  will not help. The same holds for the undo of a transaction that changes
  [neighbors, groups and policy together](../reference/reload-matrix.md#neighbors-groups-and-policy-in-one-transaction),
  for example if a neighbor does not start again.
- **A commit-confirmed rollback waits for a busy RIB.** When it changes a
  conditional advertisement and the RIB queue stays full, an abort, gNMI
  cancel or auto-revert waits for room, for up to the 30-minute settlement
  budget, where a new apply is refused after a few seconds.
- **What changed versus the pre-watchdog daemon:** a reload whose
  acknowledgements are lost, or whose reconcile result is not
  authoritative, now fences and exits 70 instead of logging an error
  and carrying on with a runtime that may not match what any surface
  reports. And coordinated shutdown no longer races an in-flight
  reload: it closes new admission, then waits on the owner's registered
  deadline and pre-armed, monotonically shortened fatal boundary. Timed
  condition-variable waits always recheck the registry and the shutdown
  wait returns only after the registry proves there is no owner. If the
  owner reaches its budget, the waiter fences it as `budget_expired`,
  preserves the configured recovery-fence grace, and invokes the same
  exit-70 boundary as the independent fatal clock. It never falls through
  to checkpointing or actor teardown with an active owner. The exact shutdown
  timing boundary is decomposed in
  [What coordinated shutdown bounds](#what-coordinated-shutdown-bounds).

## Related pages

- [ADR-0127](../adr/0127-config-transaction-settlement-watchdog.md) —
  the decision record: full authority/compensation matrix and
  acceptance evidence
- [OPERATIONS.md](../reference/operations.md#runtime-config-settlement-fail-stop)
  — the settlement fail-stop in the production reference, including
  the readiness and telemetry surface
- [deployment.md](deployment.md#systemd) — the shipped unit end to
  end
- [reload-matrix.md](../reference/reload-matrix.md) — what SIGHUP and runtime CRUD
  can apply per config field
- [format-version-namespaces.md](../reference/format-version-namespaces.md) — the
  commit-confirm locator among the daemon's durable formats
