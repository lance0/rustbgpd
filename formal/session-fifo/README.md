# Session control queue model

Run `just check-session-fifo` from the repository root to check the [control queue model](Fifo.tla) of one transport session. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash and GNU coreutils; curl is needed for the first run only. [`formal/tlc.sh`](../tlc.sh) downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Each TLC run has a 512 MiB heap. The whole recipe takes two to three minutes.

## What is checked by machine, and what is not

TLC checks the model. It does not run the Rust code. The recipe also checks that TLC reaches every action, that the command table below names every `PeerCommand` variant once, and that its eligible reads are the ones `serve_control_head` answers. Everything else here, including the action map and the barrier rows, was mapped by hand and can go stale.

| Property | Meaning |
|---|---|
| `ReadsFollowBarriers` | No read is answered while a barrier that arrived before it has yet to take effect. |
| `BarriersInOrder` | A barrier takes effect only after every live command that arrived before it. |
| `NothingAfterClose` | The session admits no frame to a connection after that connection's close. |
| `NoRefreshAfterWithdrawal` | A queued refresh sends no frame if the caller wins the ticket at timeout. |
| `CloseEndsOwnedWork` | A shared encode or replay wait never suspends while it holds a live close or a full queue. |
| `OnlyCloseEndsOwnedWork` | Held commands stop that work for no other reason. A close its caller withdrew does not count. |
| `OutboundProgress` | A waiting envelope is taken, every cursor moves, and every shared encode ends. |
| `ControlProgress` | Every accepted command is answered, applied or dropped with its caller told. |
| `WaitsEnd` | Every replay wait and close drain ends. |

The first six are invariants. The last three are temporal properties. A replay takes effect for `ReadsFollowBarriers` when its admission wait starts, not when it is acknowledged: the session answers reads during that wait on purpose, because the wait changes nothing they report. A mutation or close takes effect when it completes.

## Where the rules come from

`ReadsFollowBarriers`, `BarriersInOrder` and `NoRefreshAfterWithdrawal` rely only on our documentation.

| Rule | Source |
|---|---|
| `ReadsFollowBarriers`, `BarriersInOrder` | [ADR-0132](../../docs/adr/0132-operator-read-path.md): command channels are in order, and only canceled reads are dropped |
| `NoRefreshAfterWithdrawal` | [Changelog](../../CHANGELOG.md): a `SoftResetIn` that times out in the queue sends no later ROUTE-REFRESH |
| `NothingAfterClose` | RFC 4271 §4.5: the connection is closed right after a NOTIFICATION |
| `CloseEndsOwnedWork`, `OnlyCloseEndsOwnedWork`, `OutboundProgress`, `ControlProgress`, `WaitsEnd` | Internal consistency; no outside source |

## Bounds and fairness

`Fifo.cfg` checks the invariants with three slots each for the command channel and the held queue, one writer slot and two slices per envelope. `Liveness.cfg` checks the temporal properties with two slots each and without `change`: a withdrawn `restart` leaves the queue exactly as a mutation does, and all seven callers need more heap. The real limits are eight commands in each queue. Seven callers send one command kind each. A caller has at most one command outstanding and may send again as soon as it settles, so reads, mutations and envelopes can arrive forever. There is no state constraint and no limit on trace length.

`Fairness` is weak fairness on `Step`, `Precheck`, `Postcheck`, `Receive`, `EncodeSlice`, `AdmissionExpires`, `EndClose`, `RunHeld`, `TakeLive`, `AdmissionEnds` and `ReplayEnds`. Callers, the RIB, the peer's reading and reconnection have none. Neither do `DrainStep`, `DrainReceive`, `AdmissionPull` and `AdmissionWake`, because a deadline ends those waits. The guards stand in for `ENABLED`, which TLC evaluates slowly here; `Guards.cfg` checks that they agree with it on a smaller model.

The liveness run allows one replay and one stop per trace. If they repeat forever, each one can interrupt the run loop just when an outbound arm is ready, so weak fairness is not enough. TLC finds that trace when `Once` is empty. In the code, progress then rests on the random branch order of `tokio::select!`. The safety run lets both repeat.

The `RefreshNext` run uses only `refresh` and `replay` and adds `NoRefreshAfterWithdrawal` to the safety checks. It lets `CallerLeaves` withdraw a refresh in either queue. Once the session claims the ticket, it sends and settles in the same turn. A lost reply alone does not withdraw the command.

## Seeded mutations

Each edit must fail with the named property and TLC's exit status for it: 12 for an invariant, 13 for a temporal property. Each temporal run checks only that property.

| Mutation | Property | Exit |
|---|---|---|
| `read-in-close-drain` (shipped): a shared encode in a close drain polls commands | `ReadsFollowBarriers` | 12 |
| `unlisted-close` (shipped): owned work does not recognize a held `CloseForGracefulRestart` | `CloseEndsOwnedWork` | 12 |
| `withdrawn-close`: owned work also stops for a close its caller withdrew | `OnlyCloseEndsOwnedWork` | 12 |
| `read-on-arrival`: a read in owned work is answered without queuing | `ReadsFollowBarriers` | 12 |
| `live-before-held`: the loop takes a live command before a held one | `BarriersInOrder` | 12 |
| `send-after-close`: the cursor keeps sending after a close | `NothingAfterClose` | 12 |
| `refresh-after-close`: a refresh ignores the closed session | `NothingAfterClose` | 12 |
| `refresh-after-timeout` (shipped): a refresh ignores the caller's ticket claim | `NoRefreshAfterWithdrawal` | 12 |
| `unbounded-reads`: the check after a slice repeats while it answers reads | `OutboundProgress` | 13 |
| `no-writer-deadline`: a blocked writer has no deadline | `OutboundProgress` | 13 |
| `no-replay-deadline`: a replay wait has no deadline | `ControlProgress` | 13 |
| `no-close-deadline`: a close drain has no deadline | `WaitsEnd` | 13 |

A query behind a Stop could still report Established, and a held `CloseForGracefulRestart` did not end a replay wait. Unit tests in `control_checkpoint.rs` and `replay.rs` cover both, and the withdrawn close. `exact_export.rs` covers a queued refresh that timed out.

## Commands

Eligible reads may run between outbound slices and inside owned work, once they reach the head of the queue. Everything else waits for the run loop. Cancelable commands are dropped when their caller leaves. A withdrawn command keeps its place in the queue and does nothing when it runs.

| Class | Model caller | Variants |
|---|---|---|
| Eligible, cancelable | `read` | `QueryState`, `QueryImportPolicyTermHits`, `ExplainImportPolicy`, `ListRejectedRoutes`, `ListPrePolicyRoutes`, `BmpPrePolicyPage` |
| Eligible, withdrawable | `refresh` | `SendRouteRefresh` |
| Barrier, cancelable | `snapshot` | `ConfirmDownImport`, `QueryWarmCheckpointState` |
| Barrier with its own wait | `replay` | `ReplayOutbound` |
| Barrier, close | `stop` | `Stop`, `StopForReconnect`, `BfdDown`, `Shutdown`, `ShutdownForRestart`, `ShutdownForReplacement`, `PurgeReset`, `AdministrativeReset`, `CollisionDump`, `ResetTcpAoAfterFailedMutation`, `ResetEvpnRecoverySession` |
| Barrier, close when its check holds | `stop` or `change` | `CheckLinks` (this connection's link is down) |
| Barrier, close its caller can withdraw | `restart`, or `change` when its check fails | `CloseForGracefulRestart` (Established with ordinary or long-lived graceful restart) |
| Barrier, keeps an Established session | `change` | `BfdWithhold`, `ShutdownUnlessEstablished`, `ShutdownUnlessConnected`, `CollisionDumpUnlessEstablished` |
| Barrier, mutation | `change` | `Start`, `StartInbound`, `SetBmpViews`, `RevalidateImport`, `UpdateImportPolicy`, `PurgeImportRetention`, `EndRetainedThrough`, `UpdateExportPolicy`, `UpdateRuntimeConfig`, `UpdateGracefulShutdown`, `ActivateMaxPrefixMetrics`, `ClaimCollisionPromotion`, `ApplyTcpAoAddOnly`, `ApplyTcpAoSelection`, `CommitTcpAoSelection`, `ApplyTcpAoDelete` |
| Barrier, TCP-AO check | `change` | `PreflightTcpAoAddOnly`, `PreflightTcpAoSelection`, `ObserveTcpAoSelection`, `PreflightTcpAoDelete` |

`refresh` models the frame that `SendRouteRefresh` can send. When `answer_route_refresh` can replay retained input instead, it queues that work without sending the frame. With `only_if_owed`, `answer_refresh_command` also sends none for a family that this connection does not owe a replay. The command still has the same place in the queue.

The callers of `UpdateImportPolicy`, `UpdateExportPolicy`, `UpdateRuntimeConfig` and `UpdateGracefulShutdown` also withdraw the command when their deadline passes first. It then changes no policy or setting, but keeps its place in the queue, which is all the model tracks for these mutations.

Five mutations can end the session as a side effect. `UpdateRuntimeConfig` can lower a prefix limit below the current count. `UpdateImportPolicy` can install limits with the policy, acknowledge the change and then stop the session when it enforces the limits. The three `ApplyTcpAo*` commands can leave a key change half applied in the kernel. These are mutations, so owned work does not stop for them.

## Action map

| Model action | Implementation |
|---|---|
| `Send`, `CallerLeaves` | `PeerHandle`, `CommandTicket` and `PeerCommand::is_canceled_read` in `handle.rs` |
| `Serve`, `ServeHeld`, `Pull` | `serve_control_head`, `serve_deferred_reads`, `handle_read_during_wait` in `session/shared_group.rs` |
| `MustStop` | `deferred_commands_stop` in `session/shared_group.rs`; `PeerCommand::closes_session` in `handle.rs` |
| `RunHeld`, `TakeLive` | `run_loop`, `handle_ready_command`, `advance_ready_pending_outbound` in `session/mod.rs` |
| `Dispatch` | `handle_command`, `handle_remaining_command` in `session/commands.rs` |
| `Step`, `Advance` | `advance_pending_outbound` in `session/outbound.rs` |
| `Precheck`, `Postcheck`, `TryServe` | `after_outbound_step` in `session/mod.rs`; `try_serve_control_head` in `session/shared_group.rs` |
| `Receive`, `RibSends` | `handle_outbound_route_update` in `session/outbound.rs` |
| `EncodeSlice`, `Poll` | `encode_and_send_shared_group`, `poll_shared_group_command` in `session/shared_group.rs` |
| `DrainStep`, `DrainReceive`, `EndClose` | `drain_outbound_before_close` in `session/outbound.rs`; `manual_stop`, `administrative_reset`, `shutdown_actor` in `session/commands.rs` |
| `Close` | `close_tcp`, `handle_tcp_disconnect` in `session/io.rs`; `retire_pending_outbound` in `session/outbound.rs` |
| `AdmissionExpires`, `PeerReads` | `expire_outbound_admission` in `session/outbound.rs`; `session/writer.rs` |
| `AdmissionPull`, `AdmissionWake`, `AdmissionEnds` | `await_replay_admission`, `start_outbound_replay` in `session/replay.rs` |
| `ReplayEnds` | `poll_completion`, `finish_outbound_replay` in `session/replay.rs` |
| `Reconnect` | `drive_fsm` in `session/fsm.rs` |

Paths are relative to `crates/transport/src`.

## What the model leaves out

- Real time. Deadlines are fair actions, so the model says that a wait ends, not how soon.
- Inbound work: TCP reads, revalidation, timers, RIB backlog parking and the refusals it causes.
- `PeerHandle::owed_import_refresh`, a slot beside the queue. The run loop empties it between turns, never inside owned work, and may then send a refresh frame.
- What a read or mutation contains. Order stands in for state: an answer is stale if a barrier ahead of it has not taken effect.
- Waiting for chunks from another member's shared encode. The model assumes they arrive or the stream fails.
- The writer task. `NothingAfterClose` covers what the session hands to it, not the order of frames on the socket.
- The time bound of a close drain with a second close queued behind it. A unit test covers it.
- Other commands with a ticket. Withdrawing one changes neither its place nor when owned work stops.
- Session closes that are not commands, except the outbound admission deadline. A Cease/8 raised during a close drain is folded into the end of that drain. Closes that skip the drain take the same path.
- `CheckLinks` checks that are dropped on arrival, or merged with one already held.
