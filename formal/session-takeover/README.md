# Which connection speaks for a neighbor

Run `just check-session-takeover` from the repository root to check the [model](Takeover.tla) of how one connection takes over from another. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash and GNU coreutils; curl is needed for the first run only. [`formal/tlc.sh`](../tlc.sh) downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Two TLC runs share the machine at a time, each with four workers and a 1 GiB heap. The whole recipe takes a little more than a minute.

## What it covers

One neighbor address can have a session that is up, a second connection that wants to replace it, and an older session that is still ending. The peer manager decides between them, but it waits for answers in between, and the sessions and the RIB go on meanwhile. The model has these parts:

- the peer manager, one step for each time it waits: resolve a collision, send the candidate the current settings, claim it, end the primary, pass on what the old session left, release the candidate
- a restarting neighbor that connects again while its old session still looks Established
- a neighbor that connects again while its previous connection has not got past the OPEN exchange, whichever side opened that one
- an inbound connection that finds the session Idle or gone
- a neighbor accepted from a range, which is removed when its session ends, is never dialed, and learns its AS number from an OPEN
- each session's messages to the RIB, also while the RIB's mailbox is full and after the session has ended
- the RIB's record of the registered session and of retained routes
- disable, enable, a settings change that a live session takes, one that resets the session, lost connections, crashed sessions, answers that come too late

It starts with an Established session whose routes are in the RIB.

| Property | Meaning |
|---|---|
| `OneSpeaks` | Only the neighbor's primary session is ever Established, so at most one connection speaks for the neighbor. |
| `KeepsEstablished` | A session that is Established is not closed as the loser of a collision (RFC 4271 §6.8). |
| `KeepsPrimary` | The primary is not ended for a candidate whose connection was already gone when the manager claimed it. |
| `TakesNewer` | A newer connection from the neighbor is not refused for an older one from the neighbor that is not Established: not with its own OPEN, and not at accept while the older one is a candidate without an OPEN or one that has ended. The latter holds beside an Established session too. Nor is it refused with its own OPEN for a connection that we opened and that the neighbor has not answered in time. |
| `WaitsForOpen` | A connection from the neighbor that is still exchanging OPENs is not ended for a newer one that has not sent its own. |
| `Retained` | A takeover does not lose routes that the end of the old session should retain, including those it had received but not yet delivered. |
| `NoReturn` | The registration never goes back to a session that another one replaced. |
| `RunsSettings` | A session that is up runs the settings that the manager holds for the neighbor. |
| `TakesEdit` | Once everything is settled, a session that is up runs the configured settings. |
| `OwnAs` | Once settled, the AS number that the manager holds for a range member is the one its session's OPEN named. |
| `RibAgrees` | Once settled, the RIB has the session that is up registered, with its routes and no others. Without one it has only stale routes under a restart timer, or none. |
| `Recovers` | Once settled, an enabled neighbor is connected or about to dial again, a disabled one is Idle, an enabled range member has a connection or is gone, and no other session is left. |
| `NothingStuck` | Until everything is settled, some step can go on without the neighbor. |
| `Settles` | Once no new event comes, everything settles. This relies on the fairness stated in the module: work that can go on does. |

All but `Settles` are invariants. The fields `dumped`, `barred`, `early`, `hollow`, `lost` and `past` are read only by the properties.

## Where the rules come from

| Rule | Source |
|---|---|
| `OneSpeaks`, `KeepsEstablished` | RFC 4271 §6.8 |
| `TakesNewer`, `WaitsForOpen` | Our own reading, in the [RFC notes](../../docs/reference/rfc-notes.md#68--bgp-identifier-collision). RFC 4271 §6.8 compares identifiers only between one connection from each side and does not say which of two from the same side stays. It leaves OpenSent out of the required comparison |
| `Retained` | RFC 4724 §4.2 |
| A restarting neighbor takes over once its OPEN lists Graceful Restart | Our own [RFC notes](../../docs/reference/rfc-notes.md#42--procedures-for-the-receiving-speaker) only. By RFC 4724 §4.2 and §5 the new TCP connection alone ends the old session. Waiting for the OPEN keeps a stray connection from doing that |
| `OwnAs` | Our own documentation only: a range member has the AS number [of its OPEN](../../docs/reference/configuration.md#dynamic_neighbors), and an OPEN from another AS is [a new speaker](../../docs/reference/operations.md#graceful-restart) |
| `Recovers` | RFC 4271 §8.2.2 for a configured neighbor, which dials again. A range member is never dialed and goes away: our own documentation only, [dynamic neighbors](../../docs/reference/configuration.md#dynamic_neighbors) |
| `KeepsPrimary`, `NoReturn`, `RunsSettings`, `TakesEdit`, `RibAgrees`, `NothingStuck`, `Settles` | Internal consistency; no outside source |

## Bounds

| Run | Events | Distinct states |
|---|---|---|
| `configured-neighbor` | 3, of every kind | 666,204 |
| `range-member` | 4, of every kind | 506,120 |
| `full-mailbox` | 4: arriving and lost connections, a full RIB mailbox | 3,844,551 |
| `late-answers` | 4: arriving and lost connections, answers that come too late | 2,109,783 |
| `configured-neighbor-settles`, `range-member-settles` | as the first two, for `Settles` | the same |

Connecting, OPEN and KEEPALIVE are not events: the neighbor may do them at any time or never. The work that follows an event is not bounded. Up to five sessions exist in one trace, and a settings change happens at most once. The recipe fails if any action is never taken. Two more runs passed: a range member through 5 events of every kind (6,320,558 states), and a configured neighbor through 4 of arriving connections, disable, enable, settings changes and crashes (5,309,048).

## Seeded defects

Each run removes one or two rules through `Dropped` and must fail with the named property alone. The first seventeen were shipped bugs, or are the code before a fix:

| Rule removed | Violates |
|---|---|
| A candidate holds its KEEPALIVE until the verdict | `OneSpeaks` |
| The manager claims the candidate before it ends the primary | `KeepsPrimary` |
| A primary that came up while the collision was resolved is kept | `KeepsEstablished` |
| So is a primary that was read as Idle when the inbound connection arrived | `KeepsEstablished` |
| Without an answer, a claimed candidate releases itself only if the promotion was carried out | `OneSpeaks` |
| The candidate gets the current settings before it is claimed | `RunsSettings` |
| A session that ends hands its undelivered messages on | `RibAgrees` |
| A session registers only after its predecessor's messages are delivered | `Retained` |
| That rule, and a session names the one it replaces when it registers | `NoReturn` |
| A range member's AS number comes from the OPEN of its own session, not of a candidate | `OwnAs` |
| A range member's session is taken over only under the settings it runs | `TakesEdit` |
| Identifiers do not choose between two connections that the neighbor opened | `TakesNewer`, and `WaitsForOpen` for a range member |
| A candidate without an OPEN gives way when the neighbor connects again | `TakesNewer` |
| So does one beside an Established session | `TakesNewer` |
| A connection that we opened and that the neighbor does not answer gives way to the neighbor's own | `TakesNewer` |
| Enabling a disabled range member removes it, since nothing dials it | `Recovers` |
| A session read as Idle ends at the manager's question, also while its own messages wait for a full RIB mailbox | `KeepsEstablished` |
| A candidate that has ended gives way when the neighbor connects again | `TakesNewer` |
| Waiting notices are handled before a session is replaced | `TakesEdit` |
| A candidate that gets no verdict gives up | `NothingStuck` |
| The RIB takes routes and End-of-RIB only from the registered session | `RibAgrees` |

The model found the fourth. The regression test is `primary_established_before_its_inbound_replacement_is_kept` in `src/peer_manager/tests/collision.rs`.

The ninth run removes two rules because either one is enough: a session that waits for its predecessor cannot be overtaken by it, and a named predecessor cannot return.

## Action map

TLC checks the model, not the Rust code. This table was made by hand from reading the code, and nothing checks it. Review it when these functions change.

| Model | Implementation |
|---|---|
| `Arrive`, `Accept`, `Beside` | `handle_inbound`; `spawn_pending_inbound` and `close_silent_candidate`; its first query of the primary; `restart_negotiated`, which always holds here; `dynamic_takeover_in_range` for `Admitted` |
| `Recheck`, `Replace`, `Begin` | the Idle arm of `handle_inbound`, `replace_with_inbound` |
| `Notice`, `Handle` | `handle_one_session_notification`, `handle_session_task_exit`, `replace_unstoppable_primary` |
| `Drain` | `drain_ready_session_notifications` |
| `Resolve`, `Back`, `Promote` | `resolve_collision`, `promote_pending_inbound_unless_backoff`; `open_unanswered` for `late` |
| `Sync` | `sync_promotion_candidate` |
| `Take` | `claim_pending_inbound`, `claim_collision_promotion_timeout` |
| `EndPrimary` | `retire_primary_for_promotion`, `promote_pending_inbound_handle` |
| `Join`, `Release` | `finish_inbound_promotion`; `commit_collision_promotion`; `Inherit` is `inherit_rib_registration` and `inherit_retained_connection` |
| `Quiesce` | `quiesce_retiring_session` |
| `Learn` | `learn_remote_asn`; `handle_inbound` and the OPEN of the primary call it before the candidate is spawned or judged |
| `Remove`, `Retain` | `prepare_dynamic_notification_retirement`; `retain_dynamic_identity`, `resume_retained_dynamic` |
| `NoAnswer`, `ReleaseLost` | the timeouts of those calls, and a refusal while the session's own messages wait for a full RIB mailbox |
| `Disable`, `Enable` | `disable_peer`, `enable_peer` |
| `EditInPlace`, `EditAndReset` | a policy or runtime setting sent to the primary; `bounce_dynamic_peers_for_ranges` |
| `Command` | `handle_remaining_command`, `manual_stop` in `session/commands.rs` |
| `Dial`, `Connect`, `Open`, `Establish`, `Lose` | `drive_fsm` and its actions in `session/fsm.rs` |
| `Verdict`, `EarlyVerdict` | `hold_keepalive_for_collision_verdict`, `expire_collision_verdict_wait` |
| `Crash` | a session task that ends without a shutdown request |
| `Send`, `Deliver`, `Announce` | `send_to_rib_then` and its backlog in `session/inbound.rs` |
| `Waits` | `predecessor_tail` |
| `Exit`, `HandOff` | the end of the session task; `hand_off_rib_backlog` |
| `Deferred` | the `PeerDown` that the manager sends for a crashed session |
| `Up` | `handle_peer_up` |
| `End` | `classify_session_teardown`, `late_session_end_is_stale`, `fail_over_registration`, `handle_peer_graceful_restart` |
| `Expire` | the restart timer |

Manager functions are in `src/peer_manager`, session functions in `crates/transport/src`, and RIB functions in `crates/rib/src/manager`.

## What the model leaves out

- Real time. The manager's calls wait up to 500 ms, a candidate for its verdict 10 s; the model lets each end early at any point. Our own connection keeps its claim for 5 s without an answer; in the model that time may be over at any point.
- What decides a collision between one connection from each side. The comparison of BGP Identifiers and AS numbers is one unknown that stays the same; the [session model](../fsm/README.md) covers the exchange itself.
- Families, End-of-RIB per family and long-lived retention: see the [graceful restart model](../gr/README.md). The neighbor here has one table, announced once for each session.
- Which AS number gets which RIB identity. A range member that comes back with another AS number may lose its old routes in either way. The manager closes a connection from another AS that shares the retained identity (`shares_another_as_identity`), and releases that identity if the connection has established; in the model it stays. The manager also closes a candidate that would resume an identity which another AS's OPEN has released.
- An empty retention record. When the ended session left nothing retained and the promoted connection has an identity slot of its own, the manager keeps the record until its next check, which releases the identity (`retain_dynamic_after_graceful_takeover`). In the model the identity ends at once.
- Reasons to refuse a connection other than a disabled neighbor: BFD, prefix limits, reconnect backoff, authentication, dampening and the dynamic neighbor limit. The [run-state model](../neighbor-run-state/README.md) has the first two for a configured neighbor.
- Config transactions and the undo of a failed reload, and more than one settings change. Commands wait until the manager is done with a connection or a notice, as they do in the daemon.
- Neighbors configured by interface only, and other neighbors.
