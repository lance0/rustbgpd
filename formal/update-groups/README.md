# What an update group has sent

`just check-update-groups` checks a [TLA+ model](UpdateGroups.tla) of update groups with TLC. Clients with the same export policy share one table. It asks one question: does the RIB always know what each client still lacks, so that every client ends with exactly the routes that are exported to it?

That is not obvious, because the shared table changes before the messages are sent. When a client's queue is full, the table already holds routes that the client never got, and no longer holds routes that the client still has. The RIB keeps small records to make up for that: the prefixes that the client was sent, the group's withdrawals, and what the client held before it changed groups.

Run it from the repository root. It needs Bash, GNU coreutils, Java and 9 GB of memory, takes 3 to 13 minutes depending on the machine, and is an optional local check. The script downloads TLA+ tools 1.8.0 and verifies the pinned SHA-256; `TLA2TOOLS_JAR` names a local copy.

## Model

Two prefixes, two policies and two or three clients. The policies agree on one prefix. On the other, the second policy denies one route and changes all others. In the run with a hold, the second policy also changes the routes of the first prefix. One client gets a changed route in its old form, as when only the next hop differs and its session sets that anyway. A client may advertise a route itself, which is then never sent back to it. Each client's queue holds one message, so one unread message already fills it.

- A route changes, or a client leaves, joins again and gets its first table in one message or in pages. One client keeps our routes over a restart until End-of-RIB, as a Graceful Restart helper does.
- A client that missed a message gets a resync in one message or in pages. The pages may be given up at any time. The record of what a client was sent may be refused, as when memory for it runs out.
- One client moves to the other group, or to a table of its own when it is slow, and back. This may happen again before the first move has settled.
- Several clients of a group move together: at once, or after a preparation during which routes change. A prepared move may be refused or canceled, or commit only some of its clients.
- In a run of its own, the two prefixes are two address families, and each may be held once, as after our own restart. Clients keep what they have of a held family. Its routes change meanwhile, clients join or change their group, and the other family goes on, for a new client in pages too. If the held family has no route yet, a run of its own prepares moves of the other one. The release selects the family and sends what is owed, and there may be no room left for it in the record of a client. In another run, a released family is held again, as when another of its neighbors reconnects before its End-of-RIB. In a third, End-of-RIB of the released family waits a while after its routes, as it goes out to a few clients at a time, and prepared moves happen too.
- In one more run with a hold, injected routes that pass it come and go in the held family, and clients that join meanwhile get them too. The release may choose another route instead.
- In a run with a hold and a dataset change, policy `h` changes its export of every tagged prefix. Its live family is evaluated and sent at once, while the held family's rows keep the earlier generation until the release. A table whose policy reads a dataset is not shared again while a family is held or while any of its rows is from the earlier generation. After the release has updated the rows, a later batch can share the table again.

| Property | Meaning |
|---|---|
| `HoldsItsView` | A client that is owed nothing holds exactly what is exported to it, without its own routes, once it has read its queue. This also holds after a refused move. |
| `NoOwnRoute` | A client is never sent its own route. |
| `WithdrawsWhatWasSent` | If the RIB has a record of what a client was sent, it withdraws nothing else. |
| `OneEndOfRib` | Each session gets End-of-RIB once, and only when the client holds the whole table. During a table in pages, a route that changed after the pages had visited every prefix may still be the older one. |
| `TableIsCurrent` | Outside a prepared move, each live family has current rows. A held family may still have the previous generation. |
| `SharedTableCurrent` | When a batch delivers directly between occupied groups after a dataset change, the compared rows must match a fresh export under the new generation. |
| `NothingBeforeRelease` | No route and no End-of-RIB of a held family is sent before its release, except for an injected route. |
| `NothingStuck` | While something is owed or unread, some step can go on. |
| `ReleasedArrives` | Unless a move is prepared, live families match for connected clients without an old record, or some send or read is enabled. This does not order two releases. |
| `WorkEnds` | Every such step leaves less to do. |

`NothingStuck` and `WorkEnds` together mean that everything settles once no new event comes, provided that the work keeps being scheduled: the RIB takes its next step whenever it has one, and each client goes on reading its queue. That is an assumption: the specification has no fairness condition for it. A client that stops reading for good stays behind until its session ends.

| Run | Clients | Events | Distinct states |
|---|---|---|---|
| `everything` | 2 | 3 | 1,029,356 |
| `three-clients`: moves together, the record is never refused | 3 | 3 | 603,363 |
| `first-clients`: no client at the start, joins and leaves | 2 | 4 | 1,145,514 |
| `hold`: one client at the start, no own routes and no prepared moves | 2 | 4 | 4,126,624 |
| `hold-prepared`: route and session changes, pages and prepared moves only | 2 | 4 | 2,355,322 |
| `hold-again`: both families are released; a client joins, and then either family is held again | 2 | 4 | 3,165,110 |
| `hold-late`: End-of-RIB waits after the release; route and session changes and shared moves only | 2 | 4 | 2,772,303 |
| `hold-injected`: route and session changes, pages and injected routes that pass the hold only | 2 | 4 | 3,238,038 |

`dataset-share` allows four events for two clients. A move populates the second group. A hold and a dataset change leave a stale row in that group's table. TLC must reach a batch that reuses that table after release. Routes stay fixed and records always fit.

An event is a route change, a session change, a move, giving up the pages, the start of a hold, an injected route that comes or goes in it, or a dataset change under a hold. The release is not an event: it can come at any time. The events are bounded; the work that follows them is not. The recipe fails if any action is never taken.

The recipe then removes one rule at a time through `Dropped`. TLC must report the named property and exit with status 12, or 13 for `WorkEnds`, `SharedTableCurrent` and `NothingBeforeRelease`, so a parse error, a timeout or another violation fails the run. The first thirteen were faults in the code:

| Rule removed | Violates |
|---|---|
| A client that is behind keeps a note of a route that became its own, since the prefix stays in the table | `HoldsItsView` |
| The table is not taken for what a client was sent if the client was behind when it moved | `HoldsItsView` |
| A second move keeps what the client held before the first | `HoldsItsView` |
| A client that leaves its group for a table of its own still gets the withdrawals that it missed | `HoldsItsView` |
| A withdrawal goes only to a client that was sent the route | `WithdrawsWhatWasSent` |
| A resync that has no routes to send still sends End-of-RIB | `OneEndOfRib` |
| A release keeps the record of a client that still gets its other family in pages, even without room for the released route | `HoldsItsView` |
| During a hold, a client takes part in a shared move to a table that has a held route only with a record of what it was sent. If it has none, it gets one first | `NothingBeforeRelease` |
| During a hold, a client whose record has no room for the other family still gets nothing of the held one in a shared move | `NothingBeforeRelease` |
| Before a resync during a hold gives up a client's full record, it sends the withdrawals that only the record names, and notes those of the held family | `HoldsItsView` |
| During a hold, a client without a record gets the whole other family, and then its changes | `ReleasedArrives` |
| While End-of-RIB waits after the release, the record of what a client was sent is still in use, and the client takes no part in a shared move at once | `HoldsItsView` |
| The same for a prepared move | `HoldsItsView` |
| Committing a prepared move installs the policy of the destination group | `HoldsItsView` |
| What a client was sent is recorded before the table changes | `HoldsItsView` |
| The pages of a first table pass over a route that the release has already sent, but not once it has changed again | `HoldsItsView` |
| If a shared move during a hold drops a client's record, the held withdrawals of the move are noted for its resync | `HoldsItsView` |
| During a hold, the pages of a first table pass over the routes of the held family that have to wait | `NothingBeforeRelease` |
| If they passed over one, the client's record stays until the release | `HoldsItsView` |
| During a hold, a move is prepared only if the held family has no route, neither selected nor in the two tables | `NothingBeforeRelease` |
| A client without a record is also sent the withdrawals that it may have missed in the other family | `ReleasedArrives` |
| A prepared move during a hold sends a client with a record only prefixes that the record has | `HoldsItsView` |
| A client that leaves while it is behind takes the group's withdrawals along | `HoldsItsView` |
| So does one that moves with others, and the withdrawals of the move itself | `HoldsItsView` |
| The two groups of a prepared move wait for route changes, so the prepared difference still fits | `HoldsItsView` |
| A client reuses the comparison of another only if both write routes alike and neither owns one of them | `HoldsItsView` |
| A shared message skips a client's own routes | `NoOwnRoute` |
| End-of-RIB waits until the pages have visited every prefix once | `OneEndOfRib` |
| It also waits for the changes that were queued then | `OneEndOfRib` |
| A client without a record is resynced too | `NothingStuck` |
| A resync settles what was owed | `WorkEnds` |
| A shared move waits while selection holds back rows of a dataset-dependent table | `SharedTableCurrent` |

## Where the rules come from

Only our documentation requires `WithdrawsWhatWasSent`, the general `NoOwnRoute` rule and skipping rows already sent on release.

| Rule | Source |
|---|---|
| `HoldsItsView` | RFC 4271 §9.1.3 and §9.2, and the [invariants](../../docs/reference/rib-lifecycle.md#invariants) of the RIB: every client converges to the table that a new session would get |
| `WithdrawsWhatWasSent` | Our own documentation only: by the same invariants, a withdrawal names a route that the client holds |
| `OneEndOfRib` | RFC 4724 §2 and §4.1: End-of-RIB follows the initial update |
| `NothingBeforeRelease` | RFC 4724 §4.1. The hold and its release per family: [Restart](../../docs/reference/rib-lifecycle.md#restart) in the RIB contract |
| `NoOwnRoute` | Our [group export rule](../../docs/reference/rib-lifecycle.md). RFC 4271 §9.2 limits redistribution between internal peers; it does not specify the general source filter |
| The pages of a first table pass over a route that a release has sent | Our own documentation only: [Session comes up](../../docs/reference/rib-lifecycle.md#session-comes-up) |
| `ReleasedArrives` | Internal progress check. RFC 4724 §4.1 specifies selection deferral, not progress of the sender |
| `SharedTableCurrent` | Our own documentation only: [RIB lifecycle](../../docs/reference/rib-lifecycle.md#policy-or-config-change) says a dataset-reading table is not shared while a family is held, and [operations](../../docs/reference/operations.md#paced-job-fallbacks) lists the ineligible shape until reevaluation and release |
| `TableIsCurrent`, `NothingStuck`, `WorkEnds` | Internal consistency; no outside source |

The rules for the hold were taken from these texts, not from the code. RFC 4724, section 4.1, has a restarting speaker defer route selection for an address family until it has End-of-RIB from its peers or a timer expires, and only then advertise its routes and End-of-RIB. It does not wait for peers that restart too or lack Graceful Restart. For a held family, `HoldsItsView` and `OneEndOfRib` apply from the release on, as soon as nothing of it is owed.

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change. Paths are under `crates/rib/src/manager/`.

| Model | Implementation |
|---|---|
| `tab`, `tomb` | `GroupRibOut::table` and `tombstones` |
| `dirty`, `proof`, `base`, `extras`, `own` | `dirty_peers`, `pending_group_admitted` with `group_recovery_fallback` for `lost`, `pending_regroup_baseline`, `pending_extra_withdraws`, `adj_ribs_out` |
| `Pass`, `ToMember`, `ToSolo` | `distribute_changes_inner`; `stage_update_groups`, `emit_group_deltas_for_member_with_checkpoint`, `capture_group_admitted_keys_batch`, `defer_unsent_outbound_pass`, `member_scoped_withdraws` |
| `Tidy` | `leave_group`, `clear_grouped_member_synced` |
| `Leave`, `Depart` | `clear_outbound_peer_state`; `source_departure.rs` |
| `Join` | `send_initial_table_with_readiness`, `start_initial_member_replay` |
| `Resync`, `Settle` | `resync_dirty_peers`, `assemble_group_resync`, `clear_grouped_member_synced` |
| `Repair`, `Page`, `Complete`, `Finish`, `GiveUp` | `reconcile_grouped_resync`; `send_initial_member_page`, `sweep_initial_member_page`, `record_initial_replay_changes`; `settle_first_table`; `complete_initial_member_replay`; `recover_initial_member_replay` |
| `Move`, `MoveAlone` | `recompute_update_group_inner`, `regroup_baseline_is_actual`, `seed_dirty_private_join_proof`; `handle_peer_slow_state`; the per-member part of an export policy change |
| `Redirect` | `move_blocked_policy_member` |
| `MoveTogether` | `apply_batched_group_transition`, `batched_transition_inventory`, and `group_datasets_current` in `apply_batched_group_transition` for an occupied dataset-reading destination; for a reload built in pages `finish_reload_comparison` in `update_groups/reload_comparison.rs`, with `compare`, `forget`, `advance_reload_comparison` and `reload_comparison_settled` |
| `Dataset` | `handle_reevaluate_peer_export_policies`, `dataset_generations_after`, `reevaluate_full_pass_by_group` and `reevaluate_peer_export_policies_synchronously` |
| `Clean`, `PrepareInHold` | `clean_policy_member_refusal`, `complete_held_admission`, `clean_policy_transition_destination` |
| `Prepare`, `Change` while prepared | `begin_clean_policy_transition`, `advance_clean_policy_transition` up to `Validate`; `admit_clean_transition_seam` |
| `Needs` | `ActionProof::compare` against the old group's table, `ActionProof::delivery` for the client's own routes, `reuse_maximum_proof` for clients that write routes alike |
| `Commit`, `Refuse`, `Resume` | the `CommitMembers` phase with `CleanDelivery`, `commit_clean_policy_transition_member`; `discard_uncommitted_transition`; `deliver_owed_pair_keys` |
| `Hold` | `retain_selection_group_admission` |
| `Pages` | `paced_shape`, `live_family_beside_hold`; for a prepared move `live_family_beside_empty_hold` |
| `Inject`, `Passes`; `pass` in `Page` | `unicast_deferral_exempt`; `AdvEntry::held_back` |
| `Release`, `Freed` | `apply_selection_deferral_transitions`; `admit_missing_release_rows`, `recover_missing_initial_proof`, and for a plain release page `ReleaseProof::new`, `ReleaseProof::for_member` and the `covers_positions` skip in `release_fanout.rs` with `AdmittedKeyView::unicast_position` and `AdmittedKeyView::covers_positions` in `admitted_recovery.rs`; `protect_old` in `try_send_and_commit_outbound_update_with_group_prior_and_otc_scope` |
| `waits`, `old`, `Sweep` | `enroll_held_policy_move`, `held_policy_needs_old`, `advance_held_policy_page` for a move; `mark_release_resync` for a resync |
| `fresh` | `Replay::current`, which names a whole family, without the keys in `ReplayChanges::coalesced`: `note_replay_release`, `Replay::coalesce_rewind`, `Replay::note_changed_rows`, `record_initial_replay_changes`, `send_initial_member_page` |
| `first`, `last` | `Replay::first_table`: the pass of the scan, and the changes queued when it ended |
| `direct` | `replay_takes_change`; `settle_direct_rows` for its part in `fresh` |
| `late`, `MayEnd` | `release_marker_pending`; `selection_convergence_held` |
| `InUse` | `policy_transition_member_ready` |
| `Marker`, `Retire` | `finish_unicast_release_peer`, `complete_initial_selection_replay`, `retain_initial_group_admitted` |
| `Resync` in a hold | `filter_deferred_unicast_recovery`, `frozen_unicast_withdraw`, `selection_resync_held`; `resync_owes` in `try_send_and_commit_outbound_update_with_group_prior_and_otc_scope`, `recorded_withdrawals`, `owe_recorded_withdrawals` for a full record; `released_without_record` for none |
| `ahead` | `selection_partial_caught_up` |
| `MoveTogether` in a hold | `held_policy_mask`, `held_policy_exposed`, `record_before_held_move`, `owe_held_withdrawals`, `apply_batched_group_transition`, `filter_held_policy_release` |
| `Drain` | the client's session, and the client |

The prepared move owns its shared comparison, and nothing keeps it afterward. It stays valid because both tables wait for the commit; `Validate` refuses the move if a client's session or its way of writing routes changed. If the caller is gone, the move still commits or is refused as usual.

[ReleaseProof.tla](ReleaseProof.tla) checks a plain release page with two prefixes, p and q. Pool A stores them at positions 0 and 1. Linking another family extends the mask without moving those positions. Pool B orders the keys r, p, q. Pool C puts a gap between p and q. Records may also be flat or absent.

`ReleaseProof::for_member` checks the handle and mask length. `fresh_positions` checks the handle again and verifies the payload identity. The model treats the full staged delta as that payload. Skipping the missing-row scan also requires the member's own mask to cover every bit in the span. A partial mask forces a key-by-key check.

A member's record may be replaced once after the page is staged and before its turn, as an actor event can replace a session between release polls; the page keeps the old pool and positions. The code allows that replacement: `poll_unicast_release_distribution` returns after a phase and events arrive before the next poll, while `pass.proof` keeps only the pool handle, word count, positions and span. The guards read the current record, so a replacement with a different pool or partial coverage takes the key-by-key fallback, while one in the same pool with full coverage may reuse the positions safely. The model bounds this to one replacement per member; further replacements repeat the same check.

| Model invariant | Meaning |
|---|---|
| `SkippedRowsHeld` | A skipped missing-row scan means the member held the whole page. |
| `PageRowsReach` | After all member turns, every member outside fallback recovery holds the whole page. |
| `RecordMatchesSent` | A non-empty record names exactly the page rows sent to the member. |
| `PositionResolvesRows` | A client whose record used page positions resolves every page row to its own key in its pool. |

The `for-member-pool` control bypasses **both** handle checks. Positions 0 and 1 from A then mark r and p in B, violating `PositionResolvesRows`. `missing-pool` and `positions-cover-page` skip a needed scan (`SkippedRowsHeld`). `proof-needs-full-page` allows a partial page to stand for both rows (`PageRowsReach`). `proof-updates-sent` fails to record a send (`RecordMatchesSent`).

A reload that builds its table in pages also compares the two tables in pages. In the model this is still one step, `MoveTogether`: the move takes the comparison only after the old table has been read once and no change of either table is left to compare, and otherwise compares both tables itself or refuses the shared move if it cannot prove the comparison safe. In the Rust tests, every paged comparison that is used is checked against a comparison in one turn.

`MoveTogether` compares the two tables but not the forms that each client gets, so it may repeat a route that the client has. That is harmless, and no property forbids it.

## Left out

- The numbers of the denied paths in a group's table and what each client was told of them. They decide which denials are new events, not what a client is sent, and no reload waits for those events.
- The order of jobs, page sizes, budgets and timers. The [paced RIB model](../paced-work/README.md) covers part of that. Here a page is one prefix, and it sends the row as it is now. The shared proof walk of a joining cohort, its cursor past the last prefix, and the ordered log of changes during a first table are not modeled. `join_initial_replay_proof_walk` in [one_row_pages.rs](../../crates/rib/src/manager/tests/one_row_pages.rs) covers the proof walk.
- The paged preparation that `slow_handoff.rs` makes before a slow client moves. Here that client moves at once.
- Groups with per-client best paths, route server control communities, OTC, ORF, conditional advertisement and routes that do not fit into a message. Outbound prefix limits have a [model of their own](../outbound-limits/README.md).
- A prepared move that is refused because its clients need two different sets of rows. `Refuse` can happen for any reason.
- Datasets beyond one publication for policy `h`, dataset changes without a hold, or while a clean move is prepared or a client has a table of its own. The model checks the generation of rows already evaluated, not how a policy reads a dataset. It does not model a group's generation counters separately from its rows.
- A forced resend to a settled client. `try_paged_refresh` in [initial_member_replay.rs](../../crates/rib/src/manager/initial_member_replay.rs) captures what the client already received and resends in pages without a new initial End-of-RIB. This is neither `Join` nor an answer to a peer's ROUTE-REFRESH. `OneEndOfRib` does not check this path.
- A withdrawal hidden by route-server controls while the key remains in the shared table. `assemble_group_resync` in [update_groups/views.rs](../../crates/rib/src/manager/update_groups/views.rs) can owe that withdrawal without a tombstone.
- Protocol route refresh and shutdown. At close, `stop_resyncs` prevents further resync pages and `flush_reconcile_withdrawals` compares the client's admitted keys with its current routes.
- In the runs with a hold: a client's own routes, and a table of its own. The RIB takes no route change at all while a move is prepared in a hold; the model allows one of the live family. With End-of-RIB still waiting, resyncs in pages. The run with injected routes has no moves at all. So it does not cover `refused_blackholes`: a deleted blackhole leaves a client whose record is full while it still has routes of its old policy. Nor does it cover a learned route that takes a blackhole's place before the old routes go (`filter_held_policy_release`). The RIB tests in `partial_resync.rs` do. What a client read of such a route before its connection ended has a [model of its own](../restart-hold/README.md). So the model does not cover what a client that is behind takes along when it leaves its group for a resync in a hold: the withdrawals that only its record names. The RIB test `a_client_that_turns_slow_still_withdraws_its_paged_routes` does.
- More than one prefix per family, so a release is one step and a later batch cannot meet an earlier one. A withdrawal of a held route before the release is not checked either.
- A resync in pages during a hold. The code allows it to a client that joined during the hold; the model sends that resync in one message. In the model, a client whose record is full gives it up and then gets the live family. The code sends to one that joined during the hold right away, and still uses the old record for the withdrawals.
- When an injected route reaches a client without a record. The model sends it with another whole pass or leaves it for the release, and no property asks for it before that. The code sends it alone, or leaves it for the release if it cannot tell whether the client already has it.
- More noted withdrawals of a held family than fit in a page. The code then keeps the record, and the client's other updates wait for the release.
- A second hold that starts while a client's first table still goes out in pages. In the model the pages stop first. If a route that the client has changes before that hold, the code stops the pages too, and the RIB test `a_change_before_a_second_hold_reaches_the_client_at_the_release` covers it.
- How a hold starts and ends: which peers it waits for, and the timer. The [End-of-RIB wait model](../eor-wait/README.md) covers that.
- The first table of a client that keeps its own table, and a move from one reason for that to another, which leaves its pages and what it is owed as they are. `start_first_table` in [outbound_owing.rs](../../crates/rib/src/manager/outbound_owing.rs) sends it in pages by a cursor.
  The [private reload model](../private-reload/README.md) covers the later policy change, including a move into a group.
- VPN, EVPN, FlowSpec and other families besides IPv4 and IPv6 unicast, which keep records of their own.
- A client that connects while a release runs, or leaves and returns between its pages. The code gives it the rest of its table in pages behind the release, and treats the routes that it was already sent as current. The RIB tests in [late_clients.rs](../../crates/rib/src/manager/tests/selection_deferral_two_families/random/late_clients.rs) and [late_flaps.rs](../../crates/rib/src/manager/tests/selection_deferral_two_families/random/late_flaps.rs) cover it.
- A policy that changes while a client is down, and failures between the RIB and the client's socket.
