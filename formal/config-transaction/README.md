# Config transaction model

Run `just check-config-transaction` from the repository root to check the [transaction model](Transaction.tla). It asks one question: whatever fails during a config transaction, a commit-confirm, or the start that recovers from one, do the running configuration, the config file and the last answer to the client still agree? This is a local check, not a CI gate.

Use Java (tested with OpenJDK 21), Bash and GNU coreutils. The recipe downloads TLA+ tools 1.7.4 once and verifies the pinned SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Two TLC runs go at a time, each with four workers, a 2 GiB heap and a 300-second timeout. The whole recipe takes about two minutes on a machine with eight free cores.

## What is checked

A configuration has two parts: one that can change at run time and one that only a restart applies. The running configuration, the accepted file, the file on disk, the journaled prior, the locator and the saved candidates are separate variables. A client can apply a document, change the accepted file (gNMI `Set` and the targeted calls), start a confirmed transaction, confirm it, abort it or let it time out. The operator can edit the file at almost any time and reload.

The process can be killed at any step, also during a start. Power can fail at any step too, and then each directory keeps some prefix of its unsynced renames and unlinks.

| Invariant | Meaning |
|---|---|
| `Agrees` | When nothing is in progress, no change is half applied, and an unedited file is the accepted one with the same live part as the running configuration. The restart part may wait in the file. |
| `Allowed` | The file is one that the answers so far permit. After success it is what the client asked for, including an edit that waits for a restart. After an abort, a timeout or a restart without confirmation it is the file from before. If the daemon stopped before it answered, the old or the new file is allowed, never a mix. |
| `Refused` | After "nothing changed", the running configuration, the file and the locator are what they were. |
| `Undoable` | A transaction that waits for confirmation has a locator and a journal that hold its prior file. |
| `Starts` | A start never finds a locator without its journal, or no config file. |
| `Kept` | Recovery keeps every file that it moves away. |

An outcome that cannot be known gets no answer: the model goes to `fenced` and the process exits. Answering anyway breaks `Agrees` or `Allowed`, as the table below shows.

TLC explores three requests, two failures and one edit (283,102 distinct states), and four requests, two failures and two edits (9,805,441). The recipe fails if any action is never taken. There is no trace-length cutoff.

The recipe then removes one rule at a time and checks only the named invariant. TLC must report it and exit with status 12, so a parse error, a timeout or another violation fails the run.

| Rule removed | Violates |
|---|---|
| `pending-gate`: other changes wait for the confirmation | `Undoable` |
| `journal`: the journal precedes every other change | `Undoable` |
| `sync-before-tidy`: an earlier locator is durably gone before its journal is deleted | `Starts` |
| `sync-journal`: the journal is durable before the locator names it | `Starts` |
| `drop-locator`: a refused transaction removes its locator | `Refused` |
| `undo-live`: a refused change restores what ran | `Agrees` |
| `fence-lost-ack`: a lost acknowledgement stops the daemon | `Agrees` |
| `fence-unlink`: a confirm that cannot remove the locator is not reported as done | `Allowed` |
| `unread-edit`: a write refuses to replace an edit that the daemon has not read | `Allowed` |
| `set-on-file`: `Set` changes the accepted file, not the running configuration | `Allowed` |
| `prior-is-file`: the journal holds the accepted file, not the running configuration | `Allowed` |
| `sync-file`: the file is durable before success is reported | `Allowed` |
| `sync-unlink`: the removal of the locator is durable before the answer | `Allowed` |
| `boot-revert`: a start undoes an unconfirmed transaction | `Allowed` |
| `own-copy`: each recovery saves the candidate under its own name | `Kept` |

The daemon has broken five of these rules in the past: `set-on-file` and `prior-is-file` (an edit that waited for a restart was lost from the file), `unread-edit`, `own-copy` and `sync-before-tidy`. The last one was found with this model.

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change. Functions without a file are in `src/config_transaction_control.rs`.

| Model action | Implementation |
|---|---|
| `Apply` | `apply_with_context`, `apply_locked` |
| `Set` | `apply_gnmi_set_with_context`; `apply_transaction_to_config` in `src/gnmi_set_bridge.rs` |
| `Crud` | `run_config_bridge_accepted` in `src/reload.rs`; `persist` in `src/config_persister.rs` |
| `Confirmed` | `apply_confirmed_locked`, `accepted_prior_snapshot` |
| `Confirm` | `confirm_locked` |
| `Abort`, `Timeout` | `abort_locked`, `auto_revert`, `rollback_pending_locked` |
| `Reload`, `Adopt`, `AdoptUnclear` | the SIGHUP path in `src/reload.rs`; `replace_ack` in `src/config_persister.rs` |
| `Tidy`, `WriteJournal`, `SyncJournal`, `WriteLocator`, `SyncLocator`, `JournalFails`, `LocatorUnclear` | `LaunchIdentity::publish_with` and `Entry::publish_with` in `src/confirm_journal/v3.rs` |
| `Stage`, `StageFails` | `stage_candidate_config`; `stage` in `src/config_persister.rs` |
| `Half`, `Live`, `LiveFails`, `HalfFails`, `LiveUnclear` | `commit_apply_family` and the function of each family that it calls |
| `Publish`, `PublishFails`, `PublishUnclear`, `Sync`, `SyncUnclear` | `verify_on_disk` and `commit_staged` in `src/config_persister.rs`; `StagedWrite` in `src/confirm_journal.rs` |
| `Ack`, `AckLost` | `StagedCandidateConfig::commit` |
| `Unlink`, `UnlinkUnclear`, `SyncUnlink`, `SyncUnlinkUnclear` | `remove_locator_authority` in `src/confirm_journal/v3.rs`; `remove_pending_after_rollback` |
| `DropLocator`, `SyncDrop`, `DropUnclear` | `cleanup_uncommitted_authority` |
| `Refuse`, `Done` | the answers of the functions above; `mark_pending_rollback_failed` |
| `Exit` | `RuntimeConfigFenceReason`; the [settlement contract](../../docs/how-to/settlement-watchdog.md) |
| `Boot`, `Restore`, `SyncRestore`, `Clear`, `SyncClear` | `boot_revert_check_io_with` in `src/confirm_journal/v3.rs` |
| `Save`, `SyncSave` | `save_candidate_aside` in `src/confirm_journal/v3.rs` |
| `Load` | `main` in `src/main.rs` |
| `Edit`, `Crash` | the operator, the kernel |

## Left out

- What a configuration contains and how it is planned. `Half` stands for any partly applied change.
- A runtime change that fails and cannot be restored. The code fences, which is the same as `LiveUnclear`.
- A reload that stops partway and keeps the parts it applied, and a `Set` that touches the part that waits for a restart. In both cases a `Set` can match the running configuration and still have to change the file. The model has no such request. The [reload model](../reload/README.md) covers a failed generation.
- Filesystems that reorder changes within one directory. If the unlink of a candidate can become durable without the link that saved it, a second failure during a start can leave only the saved copy and no config file.
- An editor that does not sync its file, an edit during a start, and an edit between the last check and the rename.
- A saved name that is already taken by another file. The start refuses it and changes nothing.
- The raw prior and its metadata are one journal step. The code writes and syncs them in turn, and only the locator makes them count.
- Changes that arrive together. One coordinator serializes transactions, targeted calls and reloads, and the model takes that as given.
- History entries, a second daemon on the same file, and time. A timeout may happen at any moment while a transaction waits.
