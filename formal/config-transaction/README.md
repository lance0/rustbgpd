# Config transaction model

Run `just check-config-transaction` from the repository root to check the [transaction model](Transaction.tla). It asks one question: whatever fails during a config transaction, a commit-confirm, or the start that recovers from one, do the running configuration, the config file and the last answer to the client still agree? This is a local check, not a CI gate. The recipe also checks a [second, small model](#files-tables-and-interfaces) of the things outside the configuration that an undo depends on and a [third, small model](#undo-stopped-partway) of a daemon stop partway through an undo.

Use Java (tested with OpenJDK 21), Bash and GNU coreutils. The recipe downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Two TLC runs go at a time, each with four workers, a 2 GiB heap and a 300-second timeout; the undo-stop runs follow the others one at a time. The whole recipe takes a few minutes on a machine with eight free cores.

## What is checked

A configuration has two parts: one that can change at run time and one that only a restart applies. The running configuration, the accepted file, the file on disk, the journaled prior, the locator and the saved candidates are separate variables. A client can apply a document, change the accepted file (gNMI `Set` and the targeted calls), start a confirmed transaction, confirm it, abort it or let it time out. The operator can edit the file at almost any time and reload.

The process can be killed at any step, also during a start. Power can fail at any step too, and then each directory keeps some prefix of its unsynced renames and unlinks.

When a reload accepts a waiting edit, the accepted file can differ from the running configuration in its restart part. A confirmed transaction checks whether that accepted file still validates against the files it names. The model gives the waiting edit one outcome per edit: valid, invalid for a reason that differs from the running configuration's error, invalid for the same reason as running, or a check that does not finish. A different error or an unfinished check lets the journal and a restore use the running configuration instead; matching errors keep the accepted document. The check's time limit and its one-at-a-time permit are part of the unfinished-check outcome; their contents are in the [second model](#files-tables-and-interfaces). The outcome is chosen by an `Edit` only while no transaction is in flight, and stays through the confirm window, so a second check whose outcome changes during that window is not modelled.

| Invariant | Meaning |
|---|---|
| `Agrees` | When nothing is in progress, no change is half applied, and an unedited file is the accepted one with the same live part as the running configuration. The restart part may wait in the file. |
| `Allowed` | The file is one that the answers so far permit. After success it is what the client asked for, including an edit that waits for a restart. After an abort, a timeout or a restart without confirmation it is the file from before, except that an invalid waiting edit whose error differs from the running configuration, or whose check did not finish, is replaced by the running configuration; matching errors keep the accepted file. If the daemon stopped before it answered, the old or the new file is allowed, never a mix. |
| `Refused` | After "nothing changed", the running configuration, the file and the locator are what they were. |
| `Undoable` | At the pending reply, the durable locator names a journal with the independently chosen prior. The accepted document is the intended candidate; a later external edit may change the file. |
| `Starts` | A start never finds a locator without its journal, or no config file. |
| `Kept` | Recovery keeps every file that it moves away. |

An outcome that cannot be known gets no answer: the model goes to `fenced` and the process exits. Answering anyway breaks `Agrees` or `Allowed`, as the table below shows.

TLC explores three requests, two failures and one edit (283,102 distinct states), and four requests, two failures and two edits (9,805,441). A smaller run with one failure and `PendingChecks = TRUE` exercises the four validation outcomes for a waiting edit. The recipe fails if any action is never taken. There is no trace-length cutoff.

A separate run (`TakeBackNext`) reloads a restart-only edit and applies the running document without changing live state. `Allowed` checks that the file no longer contains the edit at success and after a process or power failure and restart.

The recipe then removes one rule at a time and checks only the named invariant. TLC must report it and exit with status 12, so a parse error, a timeout or another violation fails the run.

| Rule removed | Violates |
|---|---|
| `pending-gate`: other changes wait for the confirmation | `Undoable` |
| `journal`: the journal precedes every other change | `Undoable` |
| `save-prior`: the journal and pending record save the prior document, not the candidate | `Undoable` |
| `take-back`: applying the running document removes a waiting restart-only edit from the file | `Allowed` |
| `sync-before-tidy`: an earlier locator is durably gone before its journal is deleted | `Starts` |
| `sync-journal`: the journal is durable before the locator names it | `Starts` |
| `drop-locator`: a refused transaction removes its locator | `Refused` |
| `undo-live`: a refused change restores what ran | `Agrees` |
| `fence-lost-ack`: a lost acknowledgement stops the daemon | `Agrees` |
| `fence-unlink`: a confirm that cannot remove the locator is not reported as done | `Allowed` |
| `unread-edit`: a write refuses to replace an edit that the daemon has not read | `Allowed` |
| `set-on-file`: `Set` changes the accepted file, not the running configuration | `Allowed` |
| `prior-is-file`: the journal holds the accepted file when no fallback applies, not the running configuration | `Allowed` |
| `fallback-invalid`: an edit that fails differently from running is replaced by running | `Allowed` |
| `fallback-unclear`: a check that does not finish is replaced by running | `Allowed` |
| `matching-keeps-accepted`: matching errors keep the accepted document | `Allowed` |
| `sync-file`: the file is durable before success is reported | `Allowed` |
| `sync-unlink`: the removal of the locator is durable before the answer | `Allowed` |
| `boot-revert`: a start undoes an unconfirmed transaction | `Allowed` |
| `own-copy`: each recovery saves the candidate under its own name | `Kept` |

The daemon has broken `take-back` (the edit stayed in the file), `set-on-file` and `prior-is-file` (a waiting edit was lost), `unread-edit`, `own-copy` and `sync-before-tidy` in the past. The last one was found with this model. `prior-is-file` still catches accidental loss of a valid waiting edit; the three fallback rules separate the intended fallback to running from that loss.

## Where the rules come from

All thirteen invariants in these three models rely solely on our documentation.

| Rule | Source |
|---|---|
| `Agrees`, `Allowed`, `Refused`, `Undoable` | [ADR-0076](../../docs/adr/0076-config-transaction-model.md) and its amendments; [operations](../../docs/reference/operations.md) under “Edits that wait for a restart” |
| `Starts`, `Kept` | ADR-0076 and [ADR-0121](../../docs/adr/0121-config-history-external-policy-provenance.md#10-commit-confirm-uses-the-same-immutable-provenance). ADR-0076 compares the undo at a start with RFC 6241 §8.4, where a lost session cancels a confirmed commit unless it used `persist`. The model covers restart, not NETCONF sessions |
| An unknown outcome gets no answer, and the process exits | The [settlement contract](../../docs/how-to/settlement-watchdog.md) |
| `UndoWorks`, `Restored`, `Explained` | [Commit-confirm](../../docs/reference/operations.md#config-diff-dry-run-reload), and the paragraph on a missing interface under [neighbors](../../docs/reference/configuration.md#neighbors) |
| `TablesServed` | [FIB tables](../../docs/reference/configuration.md#fib_tables) |
| `Resumed`, `RefusedStart`, `KeptBackup` | [Operations](../../docs/reference/operations.md) under “Edits that wait for a restart” and the boot-revert paragraph; ADR-0076 amendment (2026-12-21) |

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change. Functions without a file are in `src/config_transaction_control.rs`.

| Model action | Implementation |
|---|---|
| `Apply` | `apply_with_context`, `apply_locked`; `rollback_with_context`, `apply_prepared_rollback` (a history rollback runs through the same apply path) |
| `TakeBack` | `finish_config_transaction_plan` and `file_only_sections` in `src/peer_manager/reconcile.rs` |
| `Set` | `apply_gnmi_set_with_context`; `apply_transaction_to_config` in `src/gnmi_set_bridge.rs` |
| `Crud` | `run_config_bridge_accepted` in `src/reload.rs`; `persist` in `src/config_persister.rs` |
| `Confirmed` | `apply_confirmed_locked`, `refuse_changed_sources`, `accepted_prior_snapshot`, `revertible_document`, `check_revertible` |
| `Confirm` | `confirm_locked` |
| `Abort`, `Timeout` | `abort_locked`, `auto_revert`, `rollback_pending_locked`, `revertible_document`, `PendingFiles::record_undo_document` in `src/confirm_journal/v3.rs` |
| `Reload`, `Adopt`, `AdoptUnclear` | `run_config_bridge_accepted` in `src/reload.rs`; `ConfigMutation::AdoptReloadSnapshot` in `src/config_persister.rs` acknowledges adoption without rewriting the file |
| `Tidy`, `WriteJournal`, `SyncJournal`, `WriteLocator`, `SyncLocator`, `JournalFails`, `LocatorUnclear` | `LaunchIdentity::publish_with` and `Entry::publish_with` in `src/confirm_journal/v3.rs` |
| `Stage`, `StageFails` | `stage_candidate_config`; `stage` in `src/config_persister.rs` |
| `Half`, `Live`, `LiveFails`, `HalfFails`, `LiveUnclear` | `commit_apply_family` and the function of each family that it calls. For a transaction of more than one family that is `commit_generation_locked` in `src/config_transaction_control/generation.rs`. Its peer manager reports `Live` before the file is published, and waits; `PublishFails` and its undo run there, as the [reload model](../reload/README.md) shows step by step. |
| `Publish`, `PublishFails`, `PublishUnclear`, `Sync`, `SyncUnclear` | `verify_on_disk` and `commit_staged` in `src/config_persister.rs`; `StagedWrite` in `src/confirm_journal.rs` |
| `Ack`, `AckLost` | `StagedCandidateConfig::commit` |
| `Unlink`, `UnlinkUnclear`, `SyncUnlink`, `SyncUnlinkUnclear` | `remove_locator_authority` in `src/confirm_journal/v3.rs`; `remove_pending_after_rollback` |
| `DropLocator`, `SyncDrop`, `DropUnclear` | `cleanup_uncommitted_authority` |
| `Refuse`, `Done` | the answers of the functions above; `mark_pending_rollback_failed` |
| `Exit` | `RuntimeConfigFenceReason`; the [settlement contract](../../docs/how-to/settlement-watchdog.md) |
| `Boot`, `Restore`, `SyncRestore`, `Clear`, `SyncClear` | `boot_revert_check_io_with` in `src/confirm_journal/v3.rs`; boot restores the journaled prior, which `revertible_document` chose when the transaction started. The [undo model](#undo-stopped-partway) covers a boot that keeps a document an undo wrote when the metadata holds its digest |
| `Save`, `SyncSave` | `save_candidate_aside` in `src/confirm_journal/v3.rs` |
| `Load` | `main` in `src/main.rs` |
| `Edit`, `Crash`, `CrashAfterApply` | the operator, the kernel; `Edit` also selects the validation outcome when `PendingChecks` is on |

A history rollback with a confirmation window (`rbgp config rollback N --confirm-id undo-1 --confirm-timeout 120`) enters `Confirmed` like any other confirmed apply. `Abort` or `Timeout` restores the configuration that preceded the rollback.

## Files, tables and interfaces

[`Resources.tla`](Resources.tla) looks inside a configuration: a neighbor on an interface, a list of FIB tables, and the version of each policy and dataset file that was compiled into it. The configuration file and the journal hold only the names of those files. So the old contents come from memory in an abort or a timeout, and from the files of the day in a start. Files and the interface change at any step, also between the plan of an undo and its effect, and the process can be killed at any step.

| Invariant | Meaning |
|---|---|
| `UndoWorks` | No file, table or interface makes an abort or a timeout fail. |
| `Restored` | After an undo, or a start that ends the confirm window, the earlier neighbor, tables and file contents run again. |
| `Explained` | Such a start is refused only if a file changed after the daemon accepted the confirmed transaction. |
| `TablesServed` | If the running configuration has tables, the FIB service runs. |

The state is finite, so this model has no limit on edits, transactions or restarts: 19,236 distinct states in about a second.

| Rule removed | Violates |
|---|---|
| `prior-keeps-policy`: the undo has the compiled policies of the earlier configuration | `UndoWorks` |
| `undo-reads-no-files`: it does not compile the files again | `UndoWorks` |
| `window-refuses-reload`: a reload waits for the end of the window | `UndoWorks` |
| `fib-remembers-start`: deleting the last table does not stop the FIB service | `UndoWorks` |
| `first-table-needs-start`: without the service, the first table waits for a restart | `TablesServed` |
| `undo-plans-without-link`, `undo-applies-without-link`: neither step of an undo needs the interface | `UndoWorks` |
| `confirmed-checks-sources`: a confirmed change of only the tables needs the accepted files too | `Explained` |
| `start-checks-sources`: a start that ends the window compares the files with the journal | `Restored` |

The daemon has broken `prior-keeps-policy`, `fib-remembers-start`, `confirmed-checks-sources` and both interface rules in the past.

| Model action | Implementation |
|---|---|
| `Apply`, `Check`, `PlanUndo` | `verified_external_inputs`, `finish_config_transaction_plan` in `src/peer_manager/reconcile.rs`; `classify_config_transaction_v1`, `ConfigDiff::normalize_running_fib` in `src/config/mod.rs` |
| `Check` | `apply_confirmed_locked`, `accepted_prior_snapshot`, `refuse_changed_sources` |
| `Commit`, `Undo` | `Config::resolve_transaction_neighbor` in `src/config/resolution.rs`; `resolve_static_neighbors`, `resolve_peer_session_reshape_targets`; `rollback_pending_locked` |
| `Reload` | `reject_if_pending` |
| `Start` | `boot_revert_check_io_with` in `src/confirm_journal/v3.rs`; `verify_retained_sources` in `src/config_history.rs`; `fib_reconciler_running` in `PeerManager` |

Left out: refused changes (they have no effect here), edits of the configuration file itself, an edit that waits for a restart, files that exist but do not load, a file that a changed configuration adds or stops naming, dynamic and interface-only neighbors (an interface-only neighbor needs no interface to be configured), kernel routes, and when a waiting neighbor connects.

## Undo stopped partway

[`UndoStop.tla`](UndoStop.tla) follows a confirmed transaction whose accepted file has a restart edit waiting, through an abort or timeout and a daemon stop at any step of that undo. If the accepted document still validates, the undo writes it. If it stopped validating inside the window, or its check does not finish, the undo writes the running config instead and records that document's digest in the journal metadata first. A start keeps the file only when the metadata digest matches; otherwise it restores the journaled prior, saves the replaced file aside, or refuses when the prior no longer validates. The model assumes the policy and dataset files still match the journal: when a start keeps an undo-written document, `verify_retained_sources` compares its compiled policy units and datasets against the journal manifest; when it restores the raw prior, `verify_retained_snapshot` also checks that document's exact TOML and source digest. A fresh backup moves the file even when its bytes already equal the prior; `save_candidate_aside` checks equality only when the backup name already exists.

| Invariant | Meaning |
|---|---|
| `Resumed` | When nothing is pending and no locator remains, the file is the accepted prior if it still validates, otherwise the running config that the undo wrote. |
| `RefusedStart` | A start refuses only an invalid prior without a matching undo digest, and leaves the locator in place. |
| `KeptBackup` | A start that moves a file away saves it aside. |

The state is finite and small; every action must be taken.

| Rule removed | Violates |
|---|---|
| `undo-fallback`: an undo whose accepted document stopped validating writes the running config | `Resumed` |
| `undo-digest`: a start keeps the file of an undo that wrote another document when the metadata holds its digest | `RefusedStart` |
| `keep-before-restore`: a start saves the file it replaces aside | `KeptBackup` |

| Model action | Implementation |
|---|---|
| `LoseFile` | `check_revertible` and `revertible_document` in `src/config_transaction_control.rs`; the operator or a missing named file |
| `Abort`, `Timeout`, `StartUndo` | `abort_locked`, `auto_revert`, `rollback_pending_locked`, `revertible_document` |
| `Write`, `Unlink`, `Finish` | `commit_apply_family` in `src/config_transaction_control.rs`; `commit_staged` in `src/config_persister.rs`; `remove_locator_authority` in `src/confirm_journal/v3.rs`; `remove_pending_after_rollback` |
| `Stop` | the daemon stopping before the undo answers |
| `Boot` | `boot_revert_check_io_with`, `Entry::read_config_with_digest`, `PendingFiles::record_undo_document` in `src/confirm_journal/v3.rs`; `verify_retained_sources`, `verify_retained_snapshot` in `src/config_history.rs`; `save_candidate_aside` |

## Left out

- What a configuration contains and how it is planned. `Half` stands for any partly applied change.
- A runtime change that fails and cannot be restored. The code fences, which is the same as `LiveUnclear`.
- A reload that stops partway and keeps the parts it applied, and a `Set` that touches the part that waits for a restart. In both cases a `Set` can match the running configuration and still have to change the file. `TakeBackNext` covers only native apply. The [reload model](../reload/README.md) covers a failed generation.
- Filesystems that reorder changes within one directory. The model treats `Save` as one move. The daemon syncs the directory after linking the backup and again after removing the original name. A stop between those steps can leave both names for the same file.
- An editor that does not sync its file, an edit during a start, and an edit between the last check and the rename.
- A change that arrives before the configured neighbors are registered. The API layer refuses it before anything is saved (`startup_refusal` in `crates/api/src/authz_runtime/layer.rs`).
- What a rollback does with neighbors that a prefix limit stopped. See the [neighbor model](../neighbor-run-state/README.md#config-transactions).
- A saved name that is already taken by another file. The start refuses it and changes nothing.
- The raw prior and its metadata are one journal step. The code writes and syncs them in turn, and only the locator makes them count.
- Changes that arrive together. One coordinator serializes transactions, targeted calls and reloads, and the model takes that as given.
- History entries, a second daemon on the same file, and time. A timeout may happen at any moment while a transaction waits.
- A policy or dataset file that changed or disappeared since it was accepted. The [second model](#files-tables-and-interfaces) has these.
- A validation outcome that changes between the check when a confirmed transaction starts and the check at abort or timeout in the first model, and in that model the files named by a config apart from the four outcomes. It keeps one outcome for a waiting edit until the next edit; the [undo model](#undo-stopped-partway) covers a change before an undo, and boot has only the journal and does not check again.
