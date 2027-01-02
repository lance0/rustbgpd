# Reload generation model

Run `just check-reload-model` from the repository root to check the [reload model](Reload.tla) and the smaller [dataset model](Datasets.tla). The first asks one question: while a reload, or a config transaction that runs as one, replaces export policy, dataset contents, conditional advertisements and session settings in separate steps, can a live session ever export under a mix of the old and new configuration? This is a local check, not a CI gate.

Use Java (tested with OpenJDK 21), Bash and GNU coreutils. The recipe downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Two TLC runs go at a time, each with four workers, a 768 MiB heap and a 300-second timeout. The whole recipe takes about two minutes on a machine with eight free cores.

## What is checked

Each session runs one tuple: export chain, import chain, inbound prefix limits, the dataset contents its chains and its gate read, the gate itself, the export settings a live session can take, and the settings that need a new session. A session's export chain, import chain, gate, all or none may read the dataset. Every part of a configuration may stay, change or return to an earlier version. Sessions are static, dynamic or interface-only. They may drop and reconnect at any step, and a second reload may start while a port still waits for its rebind. In a rollback, any session may fail to return.

| Invariant | Meaning |
|---|---|
| `Paired` | A session that can send runs entirely one configuration, old or new. A route change, a publication or a resync can run the exporter at any time, so this must hold in every state. During the chain walk, a continuing static sender changing chains must have both gates. Elsewhere an extra gate may only suppress routes. |
| `Loaded` | A running session's export policy reads contents of the configuration that the policy comes from. Holds and gates do not matter here, because they do not cover what a session accepts. |
| `ImportPaired` | A live session's import policy and inbound limits belong to one configuration. They install together in the policy step, survive the later hot-settings undo together, and roll back together. |
| `ImportLoaded` | A live session whose import policy reads the dataset reads contents of the configuration that its import policy and limits come from. Holds and gates do not matter here. |
| `NoFlap` | A session that may already have sent routes sees no gate beyond those of the two configurations and the one it already had. A route that both advertise is not withdrawn on the way. |
| `RolledBack` | A failed generation leaves every session and gate on what it had before. |
| `Applied` | An applied generation reaches every static and bound session, including import policy and limits, and only the new gate remains. Dynamic members may keep the old tuple until they reconnect. |
| `HoldReleased` | No export hold outlives its generation. A fail-stop, or a rollback that left a session behind, keeps it, because the daemon exits. |
| `Progress` | An unfinished generation always has a next step. |

`FailStop` also stands for a forced daemon stop during a generation or its
rollback. An orderly shutdown waits for the owned runtime-config settlement to
finish (`drain_runtime_config` in `src/main.rs`); a second signal or an
expired settlement budget fences the owner and fails the process
(`stop_waiting_on_signal` in `src/main.rs`;
`RuntimeConfigSettlementWatchdog` in
`crates/api/src/runtime_config_settlement.rs`). Once the daemon exits no
session is live, so `FailStop` clears every session and the invariants do not
constrain the holds and gates it leaves behind. A compensation that finishes
while shutdown waits follows the ordinary unwind and rollback path.

TLC explores two sessions through one reload (6,384,822 distinct states, up to swapping the two) and one session through two reloads (8,448,206). It also runs a one-session, one-reload import case (`ImportCase = TRUE`) that lets import policy and inbound limits vary; the other runs pin both to 0. The recipe fails if any action is never taken. Only the first reload adds or removes neighbors; the second keeps the set of the configuration in place. There are no other bounds and no trace-length cutoff.

The recipe then removes one rule at a time, through `Dropped` or by editing a temporary copy. It checks only the named invariant, and TLC must report it and exit with status 12, so a parse error, a timeout or another violation fails the run. One session is enough to find every one of these faults, so these runs use that bound.

| Rule removed | Violates |
|---|---|
| New contents get their own handle when a session that reads them also changes | `Paired`, `NoFlap` |
| New contents get their own handle when a retiring session's gate reads them | `Paired` |
| Retiring sessions keep a frozen dataset copy | `Paired` |
| Both gates stay attached while chains change | `Paired` |
| A continuing sender starts checking the candidate gate before its chain changes | `Paired` |
| The old gate is removed last | `Paired` |
| A port awaiting rebind keeps its gate | `Paired` |
| Rollback restores the gate last | `Paired` |
| Rollback restores the old gate, not the candidate one | `RolledBack` |
| Rollback restores contents after the sessions | `Paired`, `Loaded` |
| Rollback stops before contents and policies when a session did not return | `Paired`, `Loaded` |
| All of the above except the frozen copy and the closing order, which is how reloads used to run | `Paired` |
| Hold covers sessions taking new settings in place | `Paired` |
| A port awaiting rebind keeps its chains | `Paired` |
| A second reload judges a waiting port by the settings its session runs | `Paired` |
| A dynamic member awaiting reconnect keeps its chains | `Paired` |
| Hold survives a reconnect | `Paired` |
| Hold covers the rollback | `Paired` |
| A refused config file brings the hold back before the rollback | `Paired` |
| Changed contents and changed limits on an import reader use fresh handles | `ImportLoaded` |
| Import policy installs with its limits | `ImportPaired` |
| Rollback restores import policy and limits together | `ImportPaired`, `RolledBack` |
| Hot-settings undo keeps the candidate limits until the policy restore | `ImportPaired` |
| Rollback restores live settings | `RolledBack` |
| Additions are applied | `Applied` |
| Hold is released at the end | `HoldReleased` |
| Rollback continues past the added sessions | `Progress` |

These import faults use the one-session `ImportCase = TRUE` configuration,
because the default run fixes the import and limit versions to 0. The paired
install rule also covers an import chain that changes only its dataset handle
with the limits; the fresh-handle rule covers a limit change with unchanged
policy text.

## Datasets that change together

`Reload` gives dataset contents one version that changes in a single step. [Datasets](Datasets.tla) checks that step for a policy that reads two datasets. A reload or its rollback publishes all the datasets it changes as one set: it saves each prior snapshot, makes a shared version odd, stores the new snapshots, makes the version even and clears the priors. An evaluation loads the version, one snapshot per dataset and the version again. Under an odd version it uses the priors, and it starts over if the version moved.

| Invariant | Meaning |
|---|---|
| `OneVersion` | A finished evaluation read the contents of one configuration, and none older than the one in place when it started. |
| `NeverWaits` | An evaluation can take a step in every state, so a publication that stops halfway does not block it. |

TLC explores one evaluation against three reloads (339,744 distinct states). Each reload changes any of the two datasets and a third that the policy does not read. With two reloads, each of these faults must be found:

| Rule removed | Violates |
|---|---|
| A reload publishes its datasets as one set, not one after another | `OneVersion` |
| An evaluation validates its datasets together, not one by one | `OneVersion` |
| An evaluation uses the priors under an odd version | `OneVersion` |
| Priors are saved before the version becomes odd | `OneVersion` |
| Priors are cleared only after the version is even again | `OneVersion` |
| Priors are cleared at all | `OneVersion` |
| An evaluation checks the version again after its loads | `OneVersion` |
| The version counts publications instead of only marking one | `OneVersion` |
| An evaluation may start under an odd version | `NeverWaits` |

## Where the rules come from

Only our documentation requires the overlap in `Paired`, `RolledBack`, `Applied`, `ImportPaired` and `OneVersion`. `NoFlap` checks the gate set, not uninterrupted delivery.

| Rule | Source |
|---|---|
| `RolledBack`, `Applied` | Our own documentation only: the [reload matrix](../../docs/reference/reload-matrix.md#sighup-reload-routes) |
| `NoFlap` | Internal check on extra gates |
| `ImportPaired` | Our own documentation only: [inbound limits and import policy](../../docs/reference/reload-matrix.md#inbound-limits-and-import-policy) |
| `OneVersion` | Our own documentation only: each evaluation reads the changed datasets as one set, see [configuration reload](../../docs/reference/operations.md#configuration-reload-sighup) |
| `Paired` | [Reload matrix](../../docs/reference/reload-matrix.md) for the overlapping conditional gates; internal consistency for the version tuple |
| `Loaded`, `ImportLoaded`, `HoldReleased`, `Progress`, `NeverWaits` | Internal consistency; no outside source |

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change.

| Model action | Implementation |
|---|---|
| `Begin`, `Plan` | `plan_reload_peer_actions` in `src/config/mod.rs`; `resolve_reload_generation` in `src/peer_manager/generation.rs`; `binding_needs_replacement` in `src/peer_manager/unnumbered.rs`; `dynamic_policy_deferred` in `src/peer_manager/inbound.rs`; `peer_group_hot_cohort` in `src/peer_manager/policy.rs` |
| `InPlace` | `dataset_change_needs_new_handles` in `src/peer_manager/generation.rs`, including its import-limits check; `PreparedDatasetGeneration::rebind` in `src/config/mod.rs` |
| `Reject` | early returns of `apply_held_reload_generation`, `apply_reload_generation_inner` and `apply_resolved_generation` in `src/peer_manager/generation.rs` |
| `TakeHold`, `Release` | `hot_export_holds` in `src/peer_manager/lifecycle.rs`; `set_export_reload_holds` in `src/peer_manager/generation.rs`; `export_reload_held` in `crates/rib/src/manager/outbound_credit.rs` |
| `OpenGate` | `conditional_set_with_bindings`, `pair_gates` and `install_conditional_advertisements` in `src/peer_manager/conditional.rs`; `capture_conditional_advertisements_reading` takes the pre-publication tracker capture before `Publish` |
| `InstallChain` | `apply_resolved_policy_snapshot_nested` in `src/peer_manager/policy.rs`; `update_import_policy_via` with `ImportLimitPair::for_install` in `src/peer_manager/lifecycle.rs` and `src/peer_manager/policy.rs` |
| `Frozen` | `retirement_copy` in `crates/policy/src/datasets.rs`; retirement pins for both chains in `resolve_reload_generation` in `src/peer_manager/generation.rs` |
| `Publish` | `PreparedDatasetGeneration::publish` and `StagedDatasetCommit::commit` in `src/config/mod.rs` |
| `HotUpdate` | `hot_update_peer_in_place_owned_inner` in `src/peer_manager/lifecycle.rs`; `copy_import_limits` hot-prior order in `apply_resolved_generation` in `src/peer_manager/generation.rs` |
| `RemovePeer` | `detach_peer_for_delete` and `delete_detached_peers` in `src/peer_manager/lifecycle.rs` |
| `ReplacePeer` | `apply_peer_reshape_snapshot_classified` in `src/peer_manager/lifecycle.rs` |
| `AddPeer` | `add_peer` in `src/peer_manager/lifecycle.rs` |
| `Advance`, `Commit` | step order in `apply_resolved_generation` |
| `AskFile`, `FilePublished` | `await_config_publication` in `src/peer_manager/generation.rs`, for a config transaction only. Every session has the candidate, so the holds are open while the coordinator renames the file. A refused rename is `Fail`, which takes the holds again; a lost or late answer is `FailStop`. |
| `CloseGate` | `reconcile_conditional_advertisements` after a commit and `restore_conditional_advertisements` after a rollback, both in `src/peer_manager/conditional.rs`. On success the model closes before `Release`; Rust releases the holds before the loop reconciles pending gates. `Applied` describes the settled model, not the instant Rust replies. |
| `Fail`, `UndoSession`, `UndoFails`, `UndoContents`, `UndoAdvance` | `fail_reload_generation` and `unwind_reload_generation` in `src/peer_manager/generation.rs`; `reobserve_conditional_advertisement_datasets` and `restore_conditional_advertisements` in `src/peer_manager/conditional.rs` and `crates/rib/src/manager/conditional_advertisement.rs`; `restore_resolved_policies` in `src/peer_manager/policy.rs`; `paired_import_limits` and `ImportLimitPair::for_install` in `src/peer_manager/lifecycle.rs`, `src/peer_manager/generation.rs` and `src/peer_manager/policy.rs`; `DatasetRollback::restore` in `src/config/mod.rs`; `restore_peer_reshape_priors` in `src/peer_manager/lifecycle.rs` |
| `FailStop` | `ReloadGenerationOutcome::CompensationAmbiguous`, which is also how the undo of a config transaction ends when it fails after its first step, because it never takes `Fail`; a failed `end_import_retention_scope` or `commit_bfd_reload` in `apply_held_reload_generation` (`src/peer_manager/generation.rs`); a failed `GenerationSideEffects::restore_then_reject` (`src/reload.rs`); an operator-forced or budget fail-stop during shutdown (`drain_runtime_config`, `stop_waiting_on_signal` in `src/main.rs`; `RuntimeConfigSettlementWatchdog` in `crates/api/src/runtime_config_settlement.rs`) |
| `Down`, `Reconnect`, `Accept` | session events outside the generation; for a crashed session task, `handle_session_task_exit` in `src/peer_manager/notifications.rs`, which may delay `Reconnect` until a rollback ends |
| `Rebind` | `run_due_reconciles` in `src/peer_manager/mod.rs`; `reconcile_unnumbered` and `install_binding_gate` in `src/peer_manager/unnumbered.rs` |
| `Reload` in `Datasets` | `StagedDatasetCommit::commit` and `DatasetRollback::restore` in `src/config/mod.rs`; `DatasetHandle::refresh_batch` in `crates/policy/src/datasets.rs` |
| `Lock`, `Save`, `Odd`, `Store`, `Even`, `Clear` in `Datasets` | `DatasetHandle::publish` in `crates/policy/src/datasets.rs` |
| `Start`, `Finish`, `Retry` in `Datasets` | `consistent` in `crates/policy/src/datasets.rs`; `CompiledChain::pin_datasets` and `PinnedFrame::pin_group` in `crates/policy/src/eval.rs` |
| `LoadPrior`, `LoadCurrent` in `Datasets` | `DatasetHandle::pin_at` in `crates/policy/src/datasets.rs` |

## What this model assumes about others

| Assumption | Evidence |
|---|---|
| A replaced session starts with nothing of ours at the neighbor (`ReplacePeer`, `Reconnect`). | None. A neighbor that keeps stale routes over a graceful restart holds the old ones until End-of-RIB. |
| A dataset evaluation sees loads and stores whole and in the order of the steps (`Datasets`). | None. No test explores weaker memory orderings. |
| A daemon stop during a generation or its rollback leaves no live session for the invariants to constrain. | `drain_runtime_config` waits for the owned settlement in `src/main.rs`; `stop_waiting_on_signal` and `RuntimeConfigSettlementWatchdog::wait_until_idle_or_fail_stop` fence and fail-stop a forced or over-budget wait. The model's `FailStop` is that exit. |

## Left out

- Routes, policy verdicts and wire bytes. A mixed tuple or import pair is reported even when it would export the same routes or admit the same prefixes.
- What an import policy or inbound limit does to routes already accepted. `ImportLoaded` checks that the import chain, its limits and the contents it reads belong together, not which route they admit.
- Catalog edits, peer group changes and the config transactions of one family, which use the same gate-then-chain order.
- A config transaction's rules for dynamic members, which it resets after the generation instead of changing them in place. That leaves fewer sessions in the hot step than the model allows.
- Condition observation and settle time of conditional advertisements. The gate is one versioned value plus the contents that its `advertise_policy` or `condition_policy` reads. After contents change in place, the code keeps a condition's last decision until it observes the condition again and `settle_time` passes; the model applies the new contents at once. On a rejected dataset reload the code captures the condition trackers before publishing the new contents (`capture_conditional_advertisements_reading`), re-observes after the publication, and restores that capture after the contents and chains return (`restore_conditional_advertisements`; a definition the failed generation neither replaced nor published a dataset for keeps its live state). The model's `CloseGate` restores the prior gate and `UndoContents` restores the contents, without decisions or deadlines; an unacknowledged capture is `FailStop`.
- Batching of the policy walk. Sessions take their chains one at a time in any order, which allows every batch order.
- Individual policy walks within one export. The RIB takes one dataset snapshot across the active `advertise_policy` predicates and the export chain before it evaluates any of them. `Datasets` models the shared read, not the number or order of predicates. Condition observation remains separate.
- Memory ordering. `Datasets` makes every load and store atomic and visible at once; it checks the order of the steps, not the fences in the code.
- A closing gate install that fails and is retried later. The code keeps both gates until the retry; the model closes them before the generation ends.
- A dynamic member that gives way to a static neighbor added at its address. The code holds and pins it like a replaced session, and an undone reload leaves the router to connect again.
- `retain_pre_policy`, which does not change what a session accepts or exports. A reload turns it off after its last step that can fail.
- Static link-local address reservations and dynamic saved requests kept through a reload: `admission_hold` and `unnumbered_reload_preflight` in `src/reload.rs`, `preflight_reload_generation`, `generation_held` and `release_generation_hold` in `src/peer_manager/unnumbered.rs`, and `take_dead_lettered_pending` moved after the commit in `src/peer_manager/generation.rs`. They govern which later learned accepts or reconnects are admitted, not which configuration a live session runs; saved requests across config changes are in the [neighbor model](../neighbor-run-state/README.md).
- Outbound prefix maxima and the listener inbound inventory that the reload route stages outside the peer manager (`reload_generation_route` and `GenerationSideEffects::restore_then_reject` in `src/reload.rs`). A rejected or compensated generation restores them; a failed restore is `FailStop`. Neither changes the session tuple the model checks.
- Time, and progress under a RIB that never replies.
