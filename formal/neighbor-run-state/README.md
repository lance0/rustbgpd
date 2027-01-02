# When one neighbor may run

Run `just check-neighbor-run-state` from the repository root to check the [model](RunState.tla) of who decides whether one neighbor runs. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash and GNU coreutils; curl is needed for the first run only. [`formal/tlc.sh`](../tlc.sh) downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Two TLC runs share the machine at a time, each with four workers and a 1 GiB heap. The whole recipe takes about two minutes.

## What it covers

One static neighbor, its session with a bounded command queue, and everything that starts or stops that session:

- an operator's enable, disable, delete and add
- `admin_down` in a reload, and the undo of a reload that fails later
- a policy walk that rolls back this neighbor's changed import, holding its session task exit until the walk ends
- the prefix-limit latch, its countdown and its one automatic restart
- the late stop: a `Stop` that found no room and waits in line
- strict and non-strict BFD, with their holds and retries, a remote AdminDown, and a reload that changes strict mode
- a session replaced outside a reload, as a config transaction or an API edit does it, with or without `admin_down`, or failing and leaving no neighbor
- session crashes and the crash latch

TLC checks the model. It does not run the Rust code. The recipe also checks that TLC takes every action. The table at the end was made by hand; nothing checks it, so it can go stale.

| Property | Meaning |
|---|---|
| `Enabled` | The manager holds the neighbor enabled exactly when the last accepted decision was to run it and no latch holds it. |
| `Runs` | Once the queue, the notices and BFD's reports are settled, an enabled neighbor runs and would dial again by itself, unless BFD holds it and is not up. |
| `Gated` | Once they are settled, a neighbor with strict BFD does not dial while its BFD session is not up. |
| `Failed` | Once they are settled, a neighbor whose BFD session failed is stopped and held until BFD permits BGP or, without strict mode, an operator enables it. Without strict mode nothing else holds it: a hold also refuses inbound connections. |
| `StaysStopped` | Once they are settled, a disabled neighbor is stopped. With `Enabled`, only an enable starts it again. |
| `StopFirst` | No `Start` enters the queue while an earlier `Stop` waits for room. |
| `Undone` | An undone reload leaves the neighbor as it was: present or not, enabled or not, with its settings, its latch and its countdown. |
| `OneAttempt` | A countdown runs exactly while the one automatic attempt is owed: the neighbor was meant to run when it exceeded its limit, an interval was configured, and nothing has used or canceled the attempt. |
| `Restarts` | A countdown ends. A late stop can defer the attempt, but not forever. |
| `ExitHeld` | While the walk rolls back the changed import, it owns a primary task exit: no crash is counted and the session is not replaced. |
| `ExitReturned` | A held exit is returned to the notification channel exactly once when the walk ends. |
| `ImportOriginal` | An undone import change was attested by the session that changed it. |

All but `Restarts` are invariants. `Restarts` is a temporal property and relies on the fairness stated in the module. The variable `g` records what should happen from the decisions alone; only the properties read it. `ExitReturned` remembers whether the walk took the exit. When the walk ends it checks the queue itself, before another handler can take the notice.

`Undone` has four exceptions:

- The neighbor also exceeded the limit from before the reload, or exceeded a limit twice during it.
- It reached the crash latch.
- Its queue had no room for the restart. The rejection then names it.
- The session that exceeded the candidate's lower limit had itself started during the reload, because the reload rebuilt it or it crashed. rustbgpd names such a neighbor in the rejection and leaves it stopped. TLC finds this at once without the exception.

## Where the rules come from

Only rustbgpd's documentation specifies the administrative decisions, stop ordering, restart deadlines and transaction outcomes.

| Rule | Source |
|---|---|
| `Gated` | RFC 5882 §4.1, and the [BFD settings](../../docs/reference/configuration.md#bfd-rfc-5880--5881--5882--5883) |
| `Failed` | RFC 5882 §4.2, and the BFD settings. Routes that Graceful Restart keeps are not modeled. The daemon [removes them](../../docs/reference/rfc-notes.md#rfc-9384--bfd-down-cease-subcode) at a BFD failure, which RFC 4724 §4.2 permits. RFC 5882 §4.3.2 advises against it if BFD shares fate with the control plane |
| `Enabled`, `StaysStopped`, `StopFirst` | [Administrative state](../../docs/reference/reload-matrix.md#administrative-state) |
| `OneAttempt`, `Restarts` | `max_prefix_action` and `max_prefix_restart_seconds` under [neighbors](../../docs/reference/configuration.md#neighbors) |
| `Undone` | [Inbound limits and import policy](../../docs/reference/reload-matrix.md#inbound-limits-and-import-policy) |
| [Config transaction](#config-transactions) outcomes | Both parts of the reload matrix above, [operations](../../docs/reference/operations.md) and [ADR-0076](../../docs/adr/0076-config-transaction-model.md) |
| `Runs`, `ExitHeld`, `ExitReturned`, `ImportOriginal`, intermediate replay steps and the two-tick progress checks | Internal consistency; no outside source |

## Bounds

| Run | Queue | BFD | Reload |
|---|---|---|---|
| `two-slots` | 2 commands | none, non-strict | all except import |
| `strict-bfd` | 1 command | strict | all except import |
| `countdown-ends` (`Restarts`) | 1 command | none | in place |
| `walk-import` | 1 command | none, non-strict | import only |
| `bfd-replaced` | 1 command | non-strict and strict, which a reload can change | in place, or strict mode alone; replacements outside a reload |

The `walk-import` run uses one slot and only the import kind to keep the held-exit checks short. The real queue holds eight commands. A stop finds no room when the queue is full, whatever its size, and two slots are enough for another command to enter ahead of a waiting one. `strict-bfd` uses one slot to keep the recipe short; the same run with two slots has 5.8 million states and also passes, in about half a minute by itself.

`bfd-replaced` latches at the first crash. With two crashes and reloads that replace the session it has 7.8 million states and passes too, in about half a minute by itself.

Two crashes set the crash latch instead of three (one in `countdown-ends`), and a latched neighbor does not crash again. At most two notices wait at a time. There is no limit on the number of commands, reloads or breaches, or on trace length.

## Seeded defects

Each run removes one rule or edits the model, and must fail with the named property alone.

| Defect | Property |
|---|---|
| `late-stop` (shipped): a disable that finds no room drops its `Stop` | `StaysStopped` |
| `start-after-late-stop`: an enable, or strict BFD's release after it, does not wait for the late stop | `StopFirst` |
| `restart-after-late-stop`: the automatic restart does not wait for it, with and without strict BFD | `StopFirst` |
| `rearm-after-undo`: the reload had disabled the neighbor when its breach was handled, so the undone reload loses the automatic restart | `OneAttempt` |
| `restart-after-undo` (shipped): a neighbor stopped only by a limit that was undone stays stopped | `Undone` |
| `restore-countdown`: the undo does not put back a countdown the reload canceled | `Undone` |
| `disabled-has-no-countdown` (shipped): a breach during the reload leaves a countdown on a neighbor the undo disables again, in place or rebuilt | `OneAttempt` |
| `undone-interval-kept`: only the undone reload had configured an interval, but its countdown stays | `OneAttempt` |
| `no-restart-after-disable` (shipped): a breach reported after a disable arms a restart | `OneAttempt` |
| `undo-keeps-bfd-retry`: a reload disables a neighbor whose session has yet to take a stop from BFD, and forgets that stop; the undo then takes back the reload's own | `Gated` |
| `crash-latch-ends-countdown`: the countdown lifts a crash latch | `Enabled` |
| `bfd-start-not-retried`: BFD's `Start` finds no room and is forgotten | `Runs` |
| `undo-forgets-start`: an undone disable sends no `Start` although the session took the stop | `Runs` |
| `late-stop-never-sent`: the waiting stop never gets its turn | `Restarts` |
| `hold-owned-exit`: a primary exit during an import rollback is handled at once instead of held | `ExitHeld` |
| `return-held-exit`: the walk ends without returning the held exit | `ExitReturned` |
| `return-held-once`: the walk returns the held exit twice | `ExitReturned` |
| `replacement-keeps-bfd` (shipped): a replacement of the BGP session restarts BFD, which forgets its failure | `Failed` |
| `failure-holds-replacement` (shipped): without strict mode, the new session starts although BFD has failed | `Failed` |
| `failed-replacement-ends-bfd`: a replacement that leaves no neighbor leaves BFD running, and a neighbor added later starts under the old failure | `Failed` |
| `undo-releases-start` (shipped): an undone reload cancels or withholds the `Start` that a full queue refused before it | `Failed` |
| `permit-ends-failure` (shipped): BFD permits BGP while the queue is full, but the hold still counts as a failure. The permit ends, and BFD's next report cancels the `Start`. A second run replaces the session instead: the new one inherits the hold and never starts | `Failed` |
| `start-ends-hold`: a replacement gets its `Start`, but a hold that only waited for a `Start` stays | `Failed` |
| `enable-ends-hold` (shipped): an enable starts a session that BFD holds, but inbound connections stay refused | `Failed` |
| `enable-overrides-failure`: without strict mode, an enable waits for BFD | `Failed` |
| `enable-cancels-stop`: the stop that a full queue refused before the enable is still sent after it | `Runs` |
| `waiting-start-is-recheck`: a hold that waits for room to send its `Start` says that the session is stopped, so a BFD report that takes back the permit is not sent to it | `Gated` |
| `original-attests-undo`: a replacement session attests the import undo | `ImportOriginal` |

This model found `disabled-has-no-countdown`, `undone-interval-kept`, `undo-keeps-bfd-retry`, `permit-ends-failure`, `start-ends-hold` and `enable-cancels-stop`. The second never restarted the neighbor, but the rejection announced a restart. `Gated` looks at strict BFD only, but `undo-keeps-bfd-retry` holds without it too. Under `src/peer_manager/tests`, `disable_timeout.rs` has unit tests for the first two, the late stop and the lost restart, `admin_down.rs` for `undo-keeps-bfd-retry`, `rolled_back_limit.rs` for the undone limit, and `bfd.rs` and `bfd_walk.rs` for the rules below.

## Without strict BFD

With strict BFD every session starts held, and BFD's next report settles it. Without it the manager starts a session at once, so it must know why a neighbor is held. One rule covers this: **without strict mode, only a BFD failure that neither a permit nor an operator's enable has followed holds a neighbor. Any other hold only waits for a `Start`.**

- A replacement and an undo keep a neighbor held after such a failure. Any other `Start` that the manager sends itself ends the hold, along with the BFD command that a full queue refused.
- A permit ends the failure even if the queue has no room for the `Start` yet. The hold is then a recheck, not an initial one: the queue can have refused the stop as well, so the session can still be up and the next failure must reach it.
- An operator's enable overrides the failure in both directions, until BFD fails again. With strict BFD the neighbor stays held until BFD permits BGP.
- The undo of a reload puts back only a failure. For any other hold it sends the `Start`, as a commit does.

## Action map

| Model | Implementation |
|---|---|
| `Take` | `handle_remaining_command`, `manual_stop` in `session/commands.rs` |
| `LateStop` | the task `disable_peer_inner` spawns; `late_stop_pending` in `peer_table.rs` |
| `Connect`, `Drop` | `drive_fsm` in `session/fsm.rs`; `stop_requested` in `session/mod.rs` |
| `Breach` | the prefix-limit close in `session/mod.rs`, which sends `MaxPrefixExceeded` |
| `Crash` | a session task that ends without a shutdown request (`TaskExited`) |
| `BreachNotice` | `handle_one_session_notification`, `finish_notification_round` in `notifications.rs`; `install_max_prefix_latch` |
| `CrashNotice` | `handle_session_task_exit`, `latch_crashed_peer` in `notifications.rs`; `repeat_bfd_down`, `keep_bfd_hold_across_replacement` |
| `Enable`, `StartEnabled` | `enable_peer`, `start_enabled_peer` |
| `DisableByOperator`, `Disable` | `disable_peer`, `disable_peer_inner` |
| `Delete`, `Detach` | `delete_peer`, `detach_prepared`, `delete_detached_peers`, `settle_peer_delete` |
| `Admit` | `bfd_start_admitted` |
| `ReAdd`, `Add` | `add_peer_impl`, `add_peer_with_scope_admission`; `bfd_failure_holds_replacement` |
| `Rebuild`, `Replace` | `reconfigure_peer_classified`, `restore_reconfigured_peer`; `settle_peer_delete` leaves BFD alone |
| `Timer` | `handle_due_max_prefix_restarts`, `restart_max_prefix_peers` |
| `BfdUp`, `BfdDown`, `BfdFail`, `BfdRevoke` | `BfdStateChange`, `is_genuine_down` in `src/bfd_runtime.rs` |
| `BfdReport` | `republish_bfd_desired`, for any neighbor |
| `BfdLossInReload` | `serve_bfd_events`, `bfd_down_served_in_generation` |
| `SetBfd`, `Mark` | `set_bfd_peer_disabled`; `mark_bfd_withheld`, `recheck_bfd_permission` |
| `BfdNotice`, `Handle`, `Release`, `HoldBgp`, `Send` | `handle_bfd_state_change`, `release_bgp_bfd_hold`, `hold_bgp_for_bfd`, `enqueue_bfd_command` |
| `BfdRetry` | `retry_bfd_commands_of` |
| `Begin` | `apply_reload_generation`, `enabled_before_change`, `capture_limit_rollback`, `prepare_bfd_reload` |
| `ApplyLimit`, `UndoLimit` | `UpdateRuntimeConfig`, or the limits paired with an import policy install |
| `ApplyHot`, `UndoHot` | `apply_hot_update`, `config_admin_enable`, `rearm_max_prefix_restart`, `restore_max_prefix_latch` |
| `Retract` | `start_enabled_peer` with `EnableSource::Rollback` |
| `ApplyImport`, `UndoImport` | `update_runtime_policies_for_peer_key`, `ChangedImport::capture`, `ChangedImport::still_owns`, `finish_ended_import`, `finish_policy_rollback_refresh`, `adopt_policies_of_held_task_exit` in `policy.rs` |
| `ApplyReplace`, `UndoReplace` | `reconfigure_peer_classified`, `replace_max_prefix_restart`, `restore_peer_reshape_priors` |
| `ApplyRemove`, `UndoRemove` | steps 4 and the re-add in `unwind_reload_generation`; `install_deleted_incidents` |
| `ApplyAdd`, `UndoAdd` | step 6 of `apply_resolved_generation`, and `unwind_reload_generation` |
| `Commit`, `Abort` | `commit_bfd_reload_with_ack`, `abort_bfd_reload`, `releasable_holds` in `bfd.rs` |
| `HoldExit` | the primary-exit hold in `handle_session_task_exit` in `notifications.rs`; `rolling_back_import_of`, `hold_for_owned_walk` in `mod.rs` |
| `Settle` | `finish_limit_rollback`; `end_owned_walk` in `mod.rs` returns a held task exit |

Session paths are relative to `crates/transport/src`. The BFD functions the manager calls are in `src/peer_manager/bfd.rs`, the reload steps in `generation.rs` beside it, and the rest in `lifecycle.rs`.

## What the model leaves out

- Real time. A send that waits up to 500 ms is one step: it succeeds in a state with room and can time out in one without. The model says that a countdown ends in one attempt, not when.
- The teardown evidence itself. A held exit keeps the original session's identity available for the check. The model assumes its producer confirms teardown; the exit notice alone is not that confirmation in Rust. A replacement cannot answer for the original, nor can it invalidate an answer already received.
- Failures that fence the daemon, such as an undo whose `Start` finds no room. The daemon exits, so the trace ends there. Whether every such failure is reported as one is not checked.
- Routes and policy contents. An import change is one bit with no routes behind it. A breach can happen whenever the session is up. A neighbor stopped because an import policy that was undone let in more routes counts as a genuine prefix-limit stop: rustbgpd names it in the rejection and does not restart it.
- Other neighbors. A reload that changes only others can still fail and be undone.
- The config file of a neighbor that a failed replacement took away. If a settled change leaves it out of the file, its hold ends. Tests cover this.
- Edits to a neighbor's BFD settings other than strict mode, and the BFD scope of link-local neighbors.
- Links. A link that goes down stops a neighbor that is enabled and has `fast_external_failover` on. A reload can disable the neighbor or turn that setting off, and is then undone: a link lost in between was not acted on. So the undo asks the session it kept to check its link. `a_link_down_during_an_undone_reload_ends_the_session` in `disable_timeout.rs` tests both.
- Dynamic neighbors beyond the two cases in [Dynamic members across a transaction](#dynamic-members-across-a-transaction) (one member, one address and one pending request there), interface-only neighbors, inbound collisions, dampening, and graceful restart.
- Peer-group edits and config transactions. The latter have a [separate check](#config-transactions) because an operator can enable or disable the neighbor while a transaction awaits confirmation.
- The rest of a reload. See the [reload generation model](../reload/README.md).

## Config transactions

Run `just check-transaction-limits` to check [TransactionLimits.tla](TransactionLimits.tla) with the same tools. This optional recipe runs one TLC process at a time, with two workers for the model and one for each seeded defect.

Rollback makes two decisions. It can request a `Start` immediately if the trial limit alone stopped the neighbor. Separately, the current stop can have one **timed** restart under the restored settings. A failed rollback request leaves that countdown alone. A failed or blocked timed start spends the attempt. A fitting limit can still justify a separate rollback request.

| Invariant | What TLC checks |
|---|---|
| `Undone` | A clean undo restores the settings. It releases a first stop caused by the trial limit unless an earlier stop, operator command, crash latch, dampening capacity block or restored `admin_down` prevents it. A neighbor that the trial set `admin_down` runs again unless an operator disabled it, before the trial or during it, or a latch or block holds it. A failed request leaves the latch in place. An unbound port waits for a binding. |
| `OperatorWins` | Undo honors a disable and does not undo an enable. A new stop after an enable prevents an immediate restart, but can have its own timer. Restoring `admin_down` disables the neighbor. |
| `Disabled` | An operator disable stands even if the retiring session reports a breach, the port rebinds and time passes. Only an explicit enable ends the disable. |
| `OneAttempt` | Undo gives a remaining stop the right deadline. No timer for a spent or blocked attempt, a disable, a crash latch, a capacity stop or a stop that entered the trial without a countdown. A bound neighbor can take a due attempt. |
| `Spent` | At most one timed attempt per stop. Once spent, it has no deadline. |
| `Confirmed` | Confirm leaves the trial settings, binding, enabled state, latches and remaining time untouched. |
| `Failed` | After an undo that fails, the trial's settings are back and the rules [below](#when-the-undo-fails) hold. The next undo must still satisfy `Undone`, `OperatorWins` and `OneAttempt`. |
| `OneRevert` | The deadline undoes a trial by itself at most once, unless the operator sets a new duration. |

`g` records what happened independently of the manager's trial record. An exclusion blocks **immediate** recovery for the rest of the transaction. It does not cancel a later stop's timed attempt. For example, after a timed success and a second breach, a replacing abort drops the deadline. The second stop still needs one.

A refused save restores the original deadline for a stop that predates the trial. For a **new** stop, the restored interval decides what happens, also after an abort or a timeout. If the interval is unchanged, the countdown keeps running. If it changed, the full restored interval starts at rollback. Restoring no interval or `admin_down` cancels the trial countdown, even if an operator enabled the neighbor before the breach.

### When the undo fails

An abort or an expired deadline first stages the earlier settings. A static neighbor then takes them **before** they are saved, so it runs under them while the save is pending. An interface-only neighbor takes them after the save, and gets no new binding while they are staged. So rules 1 to 8 below concern neighbors with a configured address: an interface-only one is never replaced before the save. An operator command, a breach, a crash and the restart timer can all arrive at any point.

| The undo fails | What happens |
|---|---|
| Before it is staged: the plan is rejected, or an advertisement condition cannot be installed | Nothing changed. The trial goes on. |
| Once staged, before it reaches this neighbor | The same for this neighbor. A stop or a command since then stands, as it would without the undo. |
| After it replaced this neighbor: the save is refused, or another neighbor's replacement fails | The trial's settings are put back, by the rules below. The trial goes on. |
| The earlier settings cannot be put back, or it is unclear what was saved | The daemon exits and its next start restores the earlier settings. |
| After the save: the journal's locator cannot be removed | The same. No stop is settled first. |

After a failed undo that had replaced the neighbor:

1. A neighbor that nothing happened to is as it was before the undo: running or not, with the same latch and the same deadline. That includes a countdown that the undo canceled to restore another interval or `admin_down`. Failing again and again does not postpone it (`RetryDue`).
2. The last operator command during the undo stands. An enable holds even if the trial set `admin_down`.
3. A countdown of the trial that ran out during the undo is spent. If it started the neighbor, the neighbor runs.
4. A crash latch or a capacity block during the undo stays.
5. A stop during the undo came from settings that never took effect. The trial's settings decide about it. If the trial's limit allows the count, the neighbor is started again. Otherwise it gets the trial's interval: the running countdown if the undo did not change the interval, a full one if it did, none if the trial has none or sets `admin_down`.
6. Rule 5 starts no neighbor that an operator enabled or disabled during the trial, or that a prefix limit had already stopped, before the trial or in it. This is the rule for an undo that succeeds. Such a neighbor waits for the trial's interval. Without one it waits for an enable, even though the trial's limit allows its routes.
7. A stop during the undo that is over by the time the undo fails is forgotten: the next breach is the trial's first. One that remains counts, so a breach after its timed restart is a second stop, which a retry does not release at once.
8. The trial goes on with its history, and confirm, abort and the deadline work as before. A deadline that passes during an abort waits for the result. If it then undoes the trial itself and fails, only the operator can try again, confirm, set a new duration or restart the daemon.

An enable after the undo has restored `admin_down` is a new command over that key, not one that the undo takes back. It stays if the undo succeeds, and a stop after it has a normal countdown.

Stopping the daemon at any point of a trial or of its undo ends the trial. The next start restores the earlier settings, without the latches, countdowns and operator commands of the old process. The [transaction model](../config-transaction/README.md) covers how it finds them.

### Can a transaction keep pushing the deadline back?

Yes, if it cancels the countdown and is then aborted or times out. Undo starts the full restored interval again. With two ticks left, let one tick pass, replace the session without a timer and abort. The same stop now has two ticks left. Repeat before the second tick and the attempt never comes due.

The recipe checks `ComesDue` separately on a static neighbor with that two-tick countdown. `Refusals` must pass: save compensation puts back the original deadline. `Aborts` must produce a cycle on the unmodified model. `RetryDue` asks the same of one trial whose undo keeps failing, and must pass: every failure puts back the deadline. All three runs require progress and a clock that keeps ticking between trials or attempts. There are no new breaches, operator commands or other holds in these runs.

### Transaction bounds

One static or interface-only neighbor, initially running, configured down, disabled by an operator or stopped by a prefix limit. An earlier stop can have no countdown, a running countdown or one already due. The trial can clear `admin_down`, which does not clear a latch, and the undo then restores it. On a static neighbor the trial can also set `admin_down`. Interface-only neighbors follow the same rule, which only `unnumbered/transaction_limit.rs` tests. On an interface-only neighbor without an earlier stop, the trial can also keep an `admin_down` already in place while it changes a limit or an interval. The same on a static neighbor is not modeled, nor a trial that starts after an operator enabled the neighbor against `admin_down`. Limits range over 1 and 2; counts of 2 and 3 include equality with the restored limit and a breach of both limits. Intervals vary independently over absent, one tick and two ticks. Either setting, both or neither can change.

`Again` starts another trial on a running or prefix-latched neighbor without a separate hold. It carries the latch, remaining time and attempts spent on that stop. Neither transactions nor events have a fixed count. The history distinguishes zero, one and two or more trial stops. A crash means reaching the session-crash latch, which the idle session of a neighbor that the trial disabled can also do. An unbound port carries its state across a change of address. Its clock can run, but a timed start needs a binding.

The static transaction replaces the session, which can run before the save succeeds. A port adopts the settings at commit and keeps a running deadline if the interval stays the same. In the daemon the port takes them shortly after the commit, and a session can start with the old settings in between. That gap is not modeled; `a_restored_admin_down_ends_the_countdown_of_a_late_trial_session` tests it. Events can arrive at any point of an undo except inside one step: replacing the neighbor, putting the trial back, and settling. A notice that the old session sends while its replacement is under way counts as sent before it. An undo can fail and be retried any number of times. A trial whose own save is refused is taken back in one step, and one that cannot be taken back ends in a restart. The model assumes a matching receipt and a notice from the current or retiring primary.

`TransactionLimits` checks a trial that deletes a running or operator-disabled static neighbor and then aborts. The neighbor must return with its runtime toggle. It omits trial additions, BFD, queues and path limits. See [dynamic members](#dynamic-members-across-a-transaction) for a member at that address and the [transaction model](../config-transaction/README.md) for persistence and recovery.

### Transaction defects

The recipe checks all eight invariants. It requires every action to run and each of the 59 seeded defects to violate the named invariant in isolation. It prints the counterexample actions.

| Faults | Invariant |
|---|---|
| `spent`, `blocked`: undo revives a failed or blocked timed attempt | `Spent` |
| `disable`, `crash`, `capacity`: a stronger stop fails to cancel the attempt | `OneAttempt` |
| `late-disable`, `late-crash`: a primary reports a breach after a disable or a candidate crash latch, and undo arms a timer | `OneAttempt` |
| `late-retirement`: a disabled port gets a deadline during retirement, then restarts after abort and rebind | `Disabled` |
| `indefinite`: a stop that had no countdown acquires one | `OneAttempt` |
| `reset-refused`, `lose-canceled`: compensation moves a saved deadline or abort fails to restore a canceled countdown | `OneAttempt` |
| `restart-refused`: compensation restarts an unchanged interval instead of preserving time elapsed since the breach | `OneAttempt` |
| `refused-retime`: a new stop keeps the trial interval after a refused save restores a different one | `OneAttempt` |
| `retain-disabled`: after an operator enable and a breach, a refused save restores `admin_down` but leaves the countdown running | `OneAttempt` |
| `held-timer`: an unbound port misses its restored interval | `OneAttempt` |
| `later-stop`: an enable hides a later stop when the trial removed the interval | `OneAttempt` |
| `second-timer`: after a timed success and another breach, a replacing abort loses the second countdown | `OneAttempt` |
| `down-before-trial`: a neighbor that was `admin_down` before the trial still counts as disabled after the trial enables it, so its later stop is owed no restart | `OneAttempt` |
| `keep-running`: an abort starts an unchanged countdown again, as shipped before the fix | `OneAttempt` |
| `keep-added`: both interval adjustment and final settlement keep a timer that only the trial configured | `OneAttempt` |
| `wrong-interval`, `arm-disabled`, `failed-release-spends-timer` | `OneAttempt` |
| `no-release`, `ignore-count`, `lift-second`, `lift-crash`, `start-unbound` | `Undone` |
| `enable-disabled`: taking back `admin_down` enables a neighbor that an operator had disabled | `Undone` |
| `enable-crashed`: taking back `admin_down` enables a neighbor that the session-crash latch holds | `Undone` |
| `stay-down`: taking back `admin_down` leaves the neighbor disabled | `Undone` |
| `forget-enable`, `forget-disable` | `OperatorWins` |
| `keep-trial`: confirm clears the stop | `Confirmed` |
| `skip-readd`: abort leaves a deleted neighbor absent | `Undone` |
| `enable-deleted`: abort uses the configured default instead of the operator's disable | `Disabled` |

These break an undo that fails, or the trial after it. The number is the rule above.

| Faults | Rule | Invariant |
|---|---|---|
| `keep-undone-state`: a neighbor that the trial set `admin_down` keeps running | 1 | `Failed` |
| `carry-back`: a countdown that the undo canceled is lost | 1 | `Failed` |
| `settle-new-only`: a stop from before the undo is settled as if it were new | 1 | `Failed` |
| `staged-enable`, `staged-disable`: the command is lost | 2 | `Failed` |
| `stale`: an enable during the undo brings back the deadline of the stop that it ended | 2 | `Failed` |
| `timer-ran`: the neighbor stops again, although its timer had started it | 3 | `Failed` |
| `forget-crash`, `forget-capacity`: the neighbor runs although a crash latch or a capacity block holds it | 4 | `Failed` |
| `leave-new-stop`: a stop that the trial's limit allows stays | 5 | `Failed` |
| `lift-over-limit`: a stop that the trial's limit does not allow is lifted | 5 | `Failed` |
| `trial-interval`, `settle-new`: a stop keeps the restored interval, or gets none | 5 | `Failed` |
| `lift-excluded`: a stop after an operator enable is lifted | 6 | `Failed` |
| `forget-lifted`: a stop of the failed undo still counts, and a retry leaves the next one | 7 | `Undone` |
| `forget-earlier`: the trial's own stop is forgotten, and a retry leaves it | 8 | `Undone` |
| `overtake`: the deadline starts a second undo while an abort has replaced the neighbor | 8 | `Failed` |
| `revert-twice`: the deadline tries again by itself | 8 | `OneRevert` |
| `enabled-port`: a port enabled over the restored `admin_down` loses the countdown of a later stop, as shipped before the fix | | `OneAttempt` |
| `staged-stop`: a port whose `admin_down` the trial kept is enabled, and stops between the start of the undo and its save; the countdown survives | | `OneAttempt` |
| `run-while-saving`: a countdown keeps running over a restored `admin_down` | | `OneAttempt` |
| `bind-staged`: a new binding takes settings that are not saved | | `Failed` |
| `boot-revert`: a start keeps the unconfirmed settings | | `Undone` |

### Transaction action map

This hand-written map relates the model to Rust. TLC does not check the mapping or run the daemon.

| Action | Implementation |
|---|---|
| `Apply`, `Save` | `stage_transaction_config`, `begin_limit_trial`, `CommitConfigSnapshotStage` and publication of the configured owners |
| `TrialDelete`, `AbortDelete` | `note_trial_deletion`, `with_trial_deletion` in `src/peer_manager/lifecycle/transaction_limits.rs`; steps 4 and 6 of `apply_resolved_generation` in `generation.rs` call them for a transaction that runs as a generation |
| `Refuse`, `Abort`, `Timeout` | Save compensation, `abort_locked` and `auto_revert` in `src/config_transaction_control.rs` |
| `Confirm` | `confirm_locked` calls `finish_transaction_limits` without restoration |
| `Breach` | `MaxPrefixExceeded` in `notifications.rs`, `install_max_prefix_latch`, `note_trial_breach` |
| `Enable`, `Disable`, `Crash`, `Capacity` | `enable_peer`, `disable_peer`, `note_trial_admin`, `latch_crashed_peer`, `disable_dampening_capacity` |
| `LateNotice`, `RetireDisabled` | `MaxPrefixExceeded` after another stop, `finish_bound_peer_retirement` in `unnumbered.rs` |
| `Tick`, `TimedSuccess`, `TimedFailure`, `TimedBlocked` | `MaxPrefixLatch.deadline`, `handle_due_max_prefix_restarts`, `restart_max_prefix_peers`, `forfeit_max_prefix_restart` |
| `Unbind`, `Bind` | `HeldState`, `sync_interface_restart_policy` and the latch transfer in `unnumbered.rs` |
| `Stage` | `rollback_pending_locked`, `stage_transaction_config` with `FullRestore`, `begin_trial_undo`; `begin_trial_undo_to` before the first step of a generation that undoes |
| `Replace`, `Adopt` | `reconfigure_peer_classified` and `replace_max_prefix_restart` for a static neighbor; `CommitConfigSnapshotStage`, `sync_unnumbered_ports` and `rebind_reconfigured_port` for a port |
| `Undo` | `finish_transaction_limits` after compensation or `remove_pending_after_rollback`; `finish_limit_trial`, `restored_trial_peer` and `Breach::covered_by` in `src/peer_manager/lifecycle/transaction_limits.rs` |
| `Fail`, `Asked`, `Replay` | `rollback_static_and_snapshot`; `reconfigure_peer_classified` with the captured prior, `staged_operator_admin`, `replace_max_prefix_restart` |
| `SettleFresh`, `MayLift`, `Continue` | `restore_transaction_config`, `apply_transaction_generation`, `cancel_trial_undo`, `settle_trial_limits`, `mark_pending_rollback_failed` |
| `Rearm` | `reset_rollback_duration_locked` |
| `Reboot` | `boot_revert_check_io_with` in `src/confirm_journal/v3.rs`, after a stop or a fence |
| `Enabled`, `Reenables`, `SettleTimer` | `config_admin_enable`, `undo_keeps_disabled`, `replace_max_prefix_restart`, `MaxPrefixLatch::reschedule`, `settle_restored_timers`, `MaxPrefixLatch::settle_deadline` |
| `Resume`, `Again` | Return to the run loop, then the next `begin_limit_trial` checks `restart_owed` against the surviving deadline |

## Dynamic members across a transaction

The neighbor check ends with [DynamicIntent.tla](DynamicIntent.tla) and [StaticOverMember.tla](StaticOverMember.tla). Each follows one address through a trial and its outcome.

`DynamicIntent` covers a dynamic member's saved pending refresh, export-apply and graceful-shutdown requests (`DeadLetteredPending`) across a configuration transaction: a member drops while outside a trial, a trial removes or narrows the accepting range, admission is closed while the snapshot is staged, another range may claim the address, an abort or timeout stages the undo, and the first matching connection during that undo gets the saved requests before `finish_limit_trial` clears the trial mark. A commit drops entries the trial marked and an undo keeps them with the mark cleared. The model omits remote-ASN and peer-group matching details, request kind (one boolean), eviction at the capacity cap, and retained-identity graceful restart.

`StaticOverMember` covers a transaction that deletes a static neighbor while a router reconnects through the remaining dynamic range at the same address. The operator can disable or drain the member while the trial runs; those commands update the saved static prior. Abort replaces the member with the static neighbor and inherits the saved state. If the replacement cannot start (or another neighbor fails after it), the member is gone and the static neighbor is not restored: the trial's range owns the address again, a fresh member starts enabled, and retry restores the static neighbor with the saved state. Confirmation keeps the static neighbor deleted and discards the saved prior.

The saved state here covers only disable and drain. The daemon also restores
prefix-limit and session-crash records, which the model omits along with BFD,
route counts and other neighbors.

### Dynamic properties

| Property | Meaning |
|---|---|
| `Served` | A reconnecting dynamic member gets a saved request exactly when the entry matches its accepting range and either has no trial mark or an undo is staged. |
| `Taken` | A matching restore consumes the dead-letter entry once. |
| `OwnerMarked` | A different accepting range ends the old entry, or leaves it marked while a trial can still restore it. |
| `SettledClearsEnds` | No trial mark survives confirmation or a completed rollback. |
| `UndoKept` | An entry still owed after a rollback is kept with its wide owner and without a trial mark. |
| `RestoredHonorsSaved` | A restored static neighbor honors the operator's last disable and drain state. |
| `SavedClear` | Confirmation and a completed rollback discard the saved static prior. |
| `FailedNoStatic` | A failed rollback does not leave the static neighbor running. |
| `FailedMemberGone` | A failed rollback has displaced the live dynamic member. |
| `FreshMemberEnabled` | After a failed rollback, the next member starts enabled and undrained. |
| `ConfirmedNoStatic` | Confirmation never restores the static neighbor it deleted. |

### Dynamic bounds and seeded defects

A member leaves a request with its wide range. A narrower range accepts the router and the router leaves again. After the rollback snapshot commits, admission reopens **before** trial settlement. The first connection on the wide range must get the request then, not on a second reconnect.

A trial deletes a static neighbor and a member connects at its address. The operator disables the member. A failed restore displaces the member without putting the static neighbor back. A new member may connect enabled. Retrying the abort must still restore the disabled static neighbor unless a later command changed that choice.

| Run | Defect | Property |
|---|---|---|
| `DynamicIntent` | none (clean) | all five invariants |
| `DynamicIntent` | `ignore-restoring`: an undo does not count as restoring | `Served` |
| `DynamicIntent` | `ignore-ends-guard`: a trial mark does not block a same-range restore | `Served` |
| `DynamicIntent` | `take-entry`: a matching restore keeps the entry | `Taken` |
| `DynamicIntent` | `mismatch-marks`: a different range does not mark the entry during a trial | `OwnerMarked` |
| `DynamicIntent` | `commit-settles`: confirmation keeps a marked entry | `SettledClearsEnds` |
| `DynamicIntent` | `undo-clears-ends`: a completed rollback keeps a trial mark | `SettledClearsEnds` |
| `DynamicIntent` | `undo-keeps`: a completed rollback drops an owed entry | `UndoKept` |
| `StaticOverMember` | none (clean) | all six invariants |
| `StaticOverMember` | `success-ignores-saved`: a restored static neighbor forgets the saved state | `RestoredHonorsSaved` |
| `StaticOverMember` | `operator-saves`: operator disable/drain does not update the saved prior | `RestoredHonorsSaved` |
| `StaticOverMember` | `confirm-keeps-saved`: confirmation keeps the saved prior | `SavedClear` |
| `StaticOverMember` | `fail-keeps-static`: a failed rollback leaves the static neighbor running | `FailedNoStatic` |
| `StaticOverMember` | `fail-keeps-member`: a failed rollback leaves the displaced member running | `FailedMemberGone` |
| `StaticOverMember` | `reconnect-copies-saved`: a fresh member after a failed rollback inherits the static hold | `FreshMemberEnabled` |
| `StaticOverMember` | `confirm-restores-static`: confirmation restores the deleted static neighbor | `ConfirmedNoStatic` |

### Dynamic action map

| Model | Action | Implementation |
|---|---|---|
| `DynamicIntent` | `Accept`, `Drop`, `SetRequest` | `handle_inbound`, `DeadLetteredPending::applies_to`, `restore_dead_lettered_pending`, `dead_letter_pending_for` in `src/peer_manager/dynamic.rs` and `inbound.rs` |
| `DynamicIntent` | `Begin`, `Commit`, `Confirm`, `Abort`, `FinishUndo` | `stage_transaction_config`, `commit_static_neighbors_locked`, `finish_transaction_limits`, `finish_limit_trial`, `settle_dead_lettered_pending`, `undoing_trial` |
| `DynamicIntent` | `DeleteStaticMarks` | `delete_peer_runtime`, `end_dead_lettered_pending` |
| `StaticOverMember` | `BeginDelete`, `Confirm`, `Abort` | `delete_peer_runtime`, `note_trial_deletion`, `with_trial_deletion`, `finish_limit_trial` |
| `StaticOverMember` | `Disable`, `Enable`, `Drain`, `Undrain` | `note_trial_admin`, `set_graceful_shutdown` |
| `StaticOverMember` | `UndoSucceeds`, `UndoFails` | `commit_static_neighbors_locked`'s `add_static_peer`, `rollback_static_and_snapshot`, `restore_reconfigured_peer`, `retried_abort` paths |
