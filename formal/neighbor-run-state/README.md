# When one neighbor may run

Run `just check-neighbor-run-state` from the repository root to check the [model](RunState.tla) of who decides whether one neighbor runs. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash and GNU coreutils; curl is needed for the first run only. [`formal/tlc.sh`](../tlc.sh) downloads TLA+ tools 1.7.4 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Two TLC runs share the machine at a time, each with four workers and a 1 GiB heap. The whole recipe takes about a minute.

## What it covers

One static neighbor, its session with a bounded command queue, and everything that starts or stops that session:

- an operator's enable, disable, delete and add
- `admin_down` in a reload, and the undo of a reload that fails later
- a policy walk that rolls back this neighbor's changed import, holding its session task exit until the walk ends
- the prefix-limit latch, its countdown and its one automatic restart
- the late stop: a `Stop` that found no room and waits in line
- strict and non-strict BFD, with their holds and retries
- session crashes and the crash latch

TLC checks the model. It does not run the Rust code. The recipe also checks that TLC takes every action. The table at the end was made by hand; nothing checks it, so it can go stale.

| Property | Meaning |
|---|---|
| `Enabled` | The manager holds the neighbor enabled exactly when the last accepted decision was to run it and no latch holds it. |
| `Runs` | Once the queue, the notices and BFD's reports are settled, an enabled neighbor runs and would dial again by itself, unless BFD holds it and is not up. |
| `Gated` | Once they are settled, a neighbor with strict BFD does not dial while its BFD session is not up. |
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

## Bounds

| Run | Queue | BFD | Reload |
|---|---|---|---|
| `two-slots` | 2 commands | none, non-strict | all except import |
| `strict-bfd` | 1 command | strict | all except import |
| `countdown-ends` (`Restarts`) | 1 command | none | in place |
| `walk-import` | 1 command | none, non-strict | import only |

The `walk-import` run uses one slot and only the import kind to keep the held-exit checks short. The real queue holds eight commands. A stop finds no room when the queue is full, whatever its size, and two slots are enough for another command to enter ahead of a waiting one. `strict-bfd` uses one slot to keep the recipe short; the same run with two slots has 4.8 million states and also passes, in about half a minute by itself.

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
| `recheck-replaces-start` (shipped): an enable replaces a `Start` that BFD still owed the session, and the next BFD failure is not sent to the session | `Gated` |
| `crash-latch-ends-countdown`: the countdown lifts a crash latch | `Enabled` |
| `bfd-start-not-retried`: BFD's `Start` finds no room and is forgotten | `Runs` |
| `late-stop-never-sent`: the waiting stop never gets its turn | `Restarts` |
| `hold-owned-exit`: a primary exit during an import rollback is handled at once instead of held | `ExitHeld` |
| `return-held-exit`: the walk ends without returning the held exit | `ExitReturned` |
| `return-held-once`: the walk returns the held exit twice | `ExitReturned` |
| `original-attests-undo`: a replacement session attests the import undo | `ImportOriginal` |

This model found `disabled-has-no-countdown`, `undone-interval-kept` and `recheck-replaces-start`. The second never restarted the neighbor, but the rejection announced a restart. Under `src/peer_manager/tests`, `disable_timeout.rs` has unit tests for the first two, the late stop and the lost restart, `bfd.rs` for the third, and `rolled_back_limit.rs` for the undone limit.

## Action map

| Model | Implementation |
|---|---|
| `Take` | `handle_remaining_command`, `manual_stop` in `session/commands.rs` |
| `LateStop` | the task `disable_peer` spawns; `late_stop_pending` in `peer_table.rs` |
| `Connect`, `Drop` | `drive_fsm` in `session/fsm.rs`; `stop_requested` in `session/mod.rs` |
| `Breach` | the prefix-limit close in `session/mod.rs`, which sends `MaxPrefixExceeded` |
| `Crash` | a session task that ends without a shutdown request (`TaskExited`) |
| `BreachNotice` | `handle_one_session_notification`, `finish_notification_round` in `notifications.rs`; `install_max_prefix_latch` |
| `CrashNotice` | `handle_session_task_exit`, `latch_crashed_peer` in `notifications.rs`; `keep_bfd_hold_across_replacement` |
| `Enable`, `StartEnabled` | `enable_peer`, `start_enabled_peer` |
| `DisableByOperator`, `Disable` | `disable_peer` |
| `Delete`, `Detach` | `delete_peer`, `detach_prepared`, `delete_detached_peers`, `settle_peer_delete` |
| `ReAdd`, `Add` | `add_peer_impl`, `add_peer_with_scope_admission` |
| `Timer` | `handle_due_max_prefix_restarts`, `restart_max_prefix_peers` |
| `BfdUp`, `BfdDown`, `BfdFail`, `BfdRevoke` | `BfdStateChange`, `is_genuine_down` in `src/bfd_runtime.rs` |
| `SetBfd`, `Mark` | `set_bfd_peer_disabled`; `mark_bfd_withheld`, `recheck_bfd_permission` |
| `BfdNotice`, `Release`, `HoldBgp`, `Send` | `handle_bfd_state_change`, `release_bgp_bfd_hold`, `hold_bgp_for_bfd`, `enqueue_bfd_command` |
| `BfdRetry` | `retry_bfd_commands_of` |
| `Begin` | `apply_reload_generation`, `enabled_before_change`, `capture_limit_rollback`, `prepare_bfd_reload` |
| `ApplyLimit`, `UndoLimit` | `UpdateRuntimeConfig`, or the limits paired with an import policy install |
| `ApplyHot`, `UndoHot` | `apply_hot_update`, `config_admin_enable`, `rearm_max_prefix_restart`, `restore_max_prefix_latch` |
| `ApplyImport`, `UndoImport` | `update_runtime_policies_for_peer_key`, `ChangedImport::capture`, `ChangedImport::still_owns`, `finish_ended_import`, `finish_policy_rollback_refresh`, `adopt_policies_of_held_task_exit` in `policy.rs` |
| `ApplyReplace`, `UndoReplace` | `reconfigure_peer_classified`, `replace_max_prefix_restart`, `restore_peer_reshape_priors` |
| `ApplyRemove`, `UndoRemove` | steps 4 and the re-add in `unwind_reload_generation`; `install_deleted_incidents` |
| `ApplyAdd`, `UndoAdd` | step 6 of `apply_resolved_generation`, and `unwind_reload_generation` |
| `Commit`, `Abort` | `commit_bfd_reload_with_ack`, `abort_bfd_reload` in `bfd.rs` |
| `HoldExit` | the primary-exit hold in `handle_session_task_exit` in `notifications.rs`; `rolling_back_import_of`, `hold_for_owned_walk` in `mod.rs` |
| `Settle` | `finish_limit_rollback`; `end_owned_walk` in `mod.rs` returns a held task exit |

Session paths are relative to `crates/transport/src`. The BFD functions the manager calls are in `src/peer_manager/bfd.rs`, the reload steps in `generation.rs` beside it, and the rest in `lifecycle.rs`.

## What the model leaves out

- Real time. A send that waits up to 500 ms is one step: it succeeds in a state with room and can time out in one without. The model says that a countdown ends in one attempt, not when.
- The teardown evidence itself. A held exit keeps the original session's identity available for the check. The model assumes its producer confirms teardown; the exit notice alone is not that confirmation in Rust. A replacement cannot answer for the original, nor can it invalidate an answer already received.
- Failures that fence the daemon, such as an undo whose `Start` finds no room. The daemon exits, so the trace ends there. Whether every such failure is reported as one is not checked.
- Routes and policy contents. An import change is one bit with no routes behind it. A breach can happen whenever the session is up. A neighbor stopped because an import policy that was undone let in more routes counts as a genuine prefix-limit stop: rustbgpd names it in the rejection and does not restart it.
- Other neighbors. A reload that changes only others can still fail and be undone.
- Edits to a neighbor's BFD settings, link events and the BFD scope of link-local neighbors.
- Dynamic and interface-only neighbors, inbound connections and collisions, dampening, and graceful restart.
- Peer-group edits and config transactions. The latter have a [separate check](#config-transactions) because an operator can enable or disable the neighbor while a transaction awaits confirmation.
- The rest of a reload. See the [reload generation model](../reload/README.md).

## Config transactions

Run `just check-transaction-limits` to check [TransactionLimits.tla](TransactionLimits.tla) with the same tools. This optional recipe runs one TLC process at a time, with two workers for the model and one for each seeded defect.

A rollback can request a `Start` because the reported count fits the restored limit. The stop also has a **timed** attempt if the settings provide one. A failed rollback request leaves the countdown alone. A failed timed start spends the attempt, even if the transaction later restores the same interval. A fitting limit can still justify a separate rollback request.

| Invariant | What TLC checks |
|---|---|
| `Undone` | A clean undo restores the settings. It releases a first stop caused by the trial limit, unless an operator intervened, a crash latched the neighbor or the restored configuration disables it. A failed request leaves the latch in place. An unbound port waits for a binding. |
| `OperatorWins` | Undo honors a disable and does not undo an enable. A new stop after an enable prevents an immediate restart, but can have its own timer. Restoring `admin_down` disables the neighbor. |
| `OneAttempt` | A stop that still holds the neighbor gets the interval in force, unless the attempt ran or a disable or crash canceled it. A changed interval or a replacement starts a fresh countdown. A due, bound neighbor can take either timed outcome. |
| `Spent` | At most one timed attempt per stop. Once spent, it has no deadline. |
| `Confirmed` | Confirm leaves the trial settings, binding, enabled state, latches and remaining time untouched. |

`g` records decisions, counts and attempts independently of the manager's trial record. In particular, an exclusion blocks **immediate** recovery for the rest of the transaction. It does not cancel a later stop's timed attempt. Try a timed success, another breach, then an abort that replaces the session. The replacement loses the deadline. The new stop still needs one.

### Transaction bounds

One transaction and one initially unlatched static or interface-only neighbor. The trial enables the neighbor. The prior configuration can restore it to disabled. Both limits range over 1 and 2; counts of 2 and 3 include equality with the restored limit and a breach of both limits. Both intervals range independently over absent, one tick and two ticks. The trial can change neither setting, either one or both.

There is no bound on trial events. The history distinguishes zero, one and two or more stops. A crash stands for reaching the session-crash latch. An unbound port carries its state across a change of address. Time can pass while it lacks a binding, but a timed start needs a binding. TLC checks safety, not how soon the clock or the manager runs.

A static session can run under the trial settings before the save succeeds. A port adopts them at commit. Events can still arrive after the decision to undo, up to one atomic restore and settlement step. The model assumes a clean restore, one current source of notices, and a matching transaction receipt. It omits dynamic admission, earlier incidents, BFD, queues, path limits and journal recovery. See the [transaction model](../config-transaction/README.md) for persistence and recovery.

### Transaction defects

The recipe requires every action to run and each defect to violate the named invariant in isolation. It prints the counterexample actions.

| Faults | Invariant |
|---|---|
| `spent`: undo revives a failed timed attempt | `Spent` |
| `held-timer`: an unbound port misses its restored interval | `OneAttempt` |
| `later-stop`: an enable hides a later stop when the trial removed the interval | `OneAttempt` |
| `second-timer`: after a timed success and another breach, a replacing abort loses the second countdown | `OneAttempt` |
| `keep-added`, `wrong-interval`, `arm-disabled`, `failed-release-spends-timer` | `OneAttempt` |
| `no-release`, `ignore-count`, `lift-second`, `lift-crash`, `start-unbound` | `Undone` |
| `forget-enable`, `forget-disable` | `OperatorWins` |
| `keep-trial`: confirm clears the stop | `Confirmed` |

### Transaction action map

This hand-written map relates the model to Rust. TLC does not check the mapping or run the daemon.

| Action | Implementation |
|---|---|
| `Apply`, `Save` | `stage_transaction_config`, `begin_limit_trial`, `CommitConfigSnapshotStage` and publication of the configured owners |
| `Refuse`, `Abort`, `Timeout` | Save compensation, `abort_locked` and `auto_revert` in `src/config_transaction_control.rs` |
| `Confirm` | `confirm_locked` calls `finish_transaction_limits` without restoration |
| `Breach` | `MaxPrefixExceeded` in `notifications.rs`, `install_max_prefix_latch`, `note_trial_breach` |
| `Enable`, `Disable`, `Crash` | `enable_peer`, `disable_peer`, `note_operator_admin`, `latch_crashed_peer` |
| `Tick`, `TimedSuccess`, `TimedFailure` | `MaxPrefixLatch.deadline`, `handle_due_max_prefix_restarts`, `restart_max_prefix_peers` |
| `Unbind`, `Bind` | `HeldState`, `sync_interface_restart_policy` and the latch transfer in `unnumbered.rs` |
| `Undo` | `finish_transaction_limits` after compensation or `remove_pending_after_rollback`; `finish_limit_trial`, `restored_trial_peer` and `Breach::covered_by` in `src/peer_manager/lifecycle/transaction_limits.rs` |
| `Restore`, `SettleTimer` | `replace_max_prefix_restart`, `MaxPrefixLatch::reschedule` and settlement of the matching bound or held latch |
