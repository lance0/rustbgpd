# RPKI-to-Router model

Run `just check-rtr` from the repository root to check the [model](Rtr.tla) of RPKI-to-Router (RTR) sessions and of the manager that merges the records of several caches. It asks whether version changes, resets, lost connections, timers and a slow manager can ever publish expired or partial data, or drop data that a working cache still stands behind. This is a local check, not a CI gate.

Use Java (tested with OpenJDK 21), Bash and GNU coreutils. The recipe downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Two TLC runs go at a time, each with four workers, a 1 GiB heap and a 300-second timeout. The whole recipe takes about a minute on a machine with eight free cores.

## Where the rules come from

The rules come from RFC 8210 and draft-ietf-sidrops-8210bis-31, which defines version 2. Revision 32 moves its §10 to §11, §11 to §12 and §12 to §13 and makes error 10 non-fatal; the model has that.
Only our documentation specifies fallback on close or silence, the hourly probe and the exceptions to flushing a cache.

| Rule | Source |
|---|---|
| Data is not kept past the Expire Interval, which starts at the End of Data. | §6 of both |
| Expiry during a retry wait removes the data and selects version 2. The next attempt keeps its original deadline. | §6 of both for the independent timers; our version probe |
| Ignore startup notifications. The model starts at the highest version, handles error 4 by trying the lower version and can resume there until the next probe. | Both §7 for notifications; draft §7 for highest-first negotiation and error 4. RFC 8210 permits retry at version 0; the model uses versions 1 and 2 |
| A Serial Query names the session of the data in hand. Otherwise the router sends a Reset Query. | §8.1 of both |
| After a Cache Reset the router asks for the whole table. | §8.3 of both |
| After an incremental update that it refused, the client asks for the whole table. | Ours. §8.1 of both allows a Reset Query whenever the router "fears that it has otherwise lost its way" |
| After "no data available" it keeps asking with Reset Queries. | §8.4 of both |
| A fatal error drops the session. The draft adds that the router flushes everything it learned from that cache. | §12 of both |
| Later updates change only the data of the cache that sent them. | §10 of both |
| ASPA records exist only in version 2. | §5.12 of the draft |
| `NoNeedlessGap` | §10 of both recommends keeping data after disconnect; see [RPKI cache unreachable](../../docs/reference/operations.md#rpki-cache-unreachable) |
| `NoStalledRetry` | The sleep retry timer decreases on every tick while its removal waits to reach the manager queue. |
| `AnsweringCacheKeepsData`, `KeepsVersion`, `Settles` | Internal checks under the delivery and fairness assumptions below |

The daemon departs from the draft's flush rule in two documented ways, and the model follows it. It handles a received error 0 like a Cache Reset, because StayRTR sends that error after a restart. It keeps the last complete table after a fatal error that it finds itself, except for a corrupt Prefix PDU or a conflicting session ID in an unsolicited or duplicate response. If that error was in an incremental update, the next query is a Reset Query. The [RFC notes](../../docs/reference/rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr) have the reasons.

Two rules are only in our own documentation, the [conformance table](../../docs/reference/aspa-conformance.md#aspa-transport-over-rtr-v2-draft-ietf-sidrops-8210bis-31). The draft lowers the version only after error 4. A connection that closes, or a query that gets no answer, before the cache accepts version 2 counts as a refusal too, unless the client still has version 2 data. That stays so after a Cache Reset, a changed session or anything else that makes the next query a Reset Query. After a fallback the client asks for version 2 again on a new connection, at the first refresh after an hour. Section 7 of the draft permits a new negotiation that way but sets no time.

## What is checked

A cache has a session, a serial and a table for each pair of them. It speaks version 2, or only version 1; then it answers a version 2 query with error 4, closes the connection or says nothing. It may publish a new serial, with or without a PDU in the update that the client refuses each time, restart with a new session and another version, have no data for a while, go down, hang and come back. The connection may be cut or stall after any PDU, and a wrong-length Prefix PDU, a Cache Reset or error 0, 10, 12 or 13 may cut into a table. The manager may fall behind and may lose an update to a panic.

| Property | Meaning |
|---|---|
| `NothingExpired` | The manager never installs an expired table. Published data may outlive expiry while any update for that cache is in flight; the model puts no time bound on that delay. |
| `AnsweringCacheKeepsData` | Data expires only if the cache was of no use to the client for at least one tick since the last End of Data. A refused, closed or unanswered version 2 probe is not a reason. |
| `NoNeedlessGap` | Data is removed without a replacement only when it expires or after a fatal error. A cache restart is neither. |
| `KeepsVersion` | While the client has version 2 data, a closed connection or silence does not move it to version 1. Only error 4 does. |
| `WholeTables` | The manager holds exactly one table that the cache had: never a part of one, a mix of two, or ASPA records from a version 1 session. |
| `EpochMatches` | A queued Serial Query names the client's current session, serial and version. When delivery has drained and no full update is pending, the manager agrees with that live epoch. |
| `FatalFlushes` | After a wrong-length Prefix PDU, a conflicting unsolicited or duplicate response, or a fatal Error Report, the client clears the epoch and the manager drops that cache's records. |
| `Union` | The published records are the union of what the caches hold. A record that two caches have survives the loss of one, and a dead cache's own records go. |
| `Settles` | Once events stop, the manager holds the cache's latest table, by session and serial, at the best version the cache speaks, and keeps it. |

TLC explores one cache through two events, and two caches with a common record through one event, or through two if the manager keeps up. `Settles` covers one cache through two events with a prompt manager. The recipe prints the distinct state counts and fails if any action is never taken. There is no trace-length cutoff.

Time runs in ticks: refresh 2, retry 1, transaction deadline 1, version 2 probe 3, expire 9, or 4 with two caches. The order of the first four matches the defaults. The refresh timer starts once the message sent before it is in its queue, as in the client; the retry timer starts when the session ends, so its wait goes on while a removal is delivered to the manager. Expiry and the probe do not wait for a slow manager. Nine ticks are enough for a refresh, an unanswered probe and the retries that two events can cost.

The recipe then removes one rule at a time through `Dropped`. TLC must report the named property and exit with status 12, or 13 for `Settles`, so a parse error, a timeout or another violation fails the run. The first ten were shipped bugs:

| Rule removed | Violates |
|---|---|
| A client with version 1 data resumes at version 1 and accepts another refusal (three rules, as it was before them) | `AnsweringCacheKeepsData` |
| After a failed probe the client returns to version 1 and waits before the next probe; an unanswered one counts as a refusal (both rules) | `AnsweringCacheKeepsData` |
| An unanswered version 2 query counts as a refusal | `Settles` |
| The manager checks the expiry of an update before it installs it | `NothingExpired` |
| A wrong-length Prefix PDU flushes the cache's data | `FatalFlushes` |
| After a refused incremental update the client asks for the whole table | `AnsweringCacheKeepsData` |
| A reset keeps the version of the data in hand | `KeepsVersion` |
| Error 0 keeps the data | `NoNeedlessGap` |
| A version 1 session probes version 2 again | `Settles` |
| A conflicting unsolicited or duplicate response flushes the cache's data | `FatalFlushes` |
| A Serial Query carries the serial of the last accepted End of Data | `EpochMatches` |
| Error 0 voids the serial state | `AnsweringCacheKeepsData` |
| Error 10 keeps the data | `NoNeedlessGap` |
| A fatal Error Report flushes the cache's data | `FatalFlushes` |
| Data also expires while the cache is unreachable | `NothingExpired` |
| The manager expires data of a cache that owes it a full table | `NothingExpired` |
| Only an End of Data completes a table | `WholeTables` |
| A Cache Reset discards the records received so far | `WholeTables` |
| The manager drops deltas until the full table it asked for | `WholeTables` |
| Removing a cache keeps the records that another cache has | `Union` |
| The retry timer runs while a removal waits for room in the manager queue | `NoStalledRetry` |

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change. Client functions are in `crates/rpki/src/rtr_client.rs` and manager functions in `crates/rpki/src/vrp_manager.rs`.

| Model | Implementation |
|---|---|
| `Dial` | `prepare_fresh_connection_attempt`, `take_resync_request`, `v2_reprobe_due`, `dial`; the start of `connect_and_run` and `run_v1_fallback_session`, then the expiry check in `run_session` and `flush_data` |
| `Fetch`, `Query`, `Ask` | `run_session`, `current_query_kind`, `build_query_pdu`, `send_query` |
| `Void` | `require_full_table`, and the refusal in `run_session` |
| `Receive` in phase `fetch`, `StartOver` | `fetch_until_end_of_data`; `next_pdu` for wrong lengths, early notifies and conflicting duplicate responses |
| `Receive` in phase `wait`, `Requery` | `handle_idle_pdus`, `next_pdu` for conflicting unsolicited responses, `wait_for_next_query`; the loop in `run_session` |
| `Commit` | `commit_end_of_data` and the update sent after it |
| `Refused`, `SelectV1` | `should_fallback_to_v1`, `run_v1_fallback_session`, `select_v1_until_reprobe` |
| `End`, `Fatal` | `end_session`, `RtrError::disposition` |
| `Disconnect`, `Wake` | `handle_disconnected_session`, before and after its sleep |
| the clocks in `ClientStep` | `check_deadlines` and the timeouts in `fetch_until_end_of_data`; the timers in `wait_for_next_query` |
| `Deliver` | `send_enhanced` into the bounded update channel |
| `Take` | `run`, `receive`, `handle_enhanced_update`, `discard_if_expired`, `handle_accepted_update`, `accept` |
| `Install`, `Forget` | `stage`, `commit` and `distribute`; `remove_cache` |
| `PendingExpiry` | `pending_expiry` in `run` |
| `LoseUpdate`, `Resync` | `record_fault` and `request_resync` in `receive` |
| `Reply`, `Update`, `Restart`, `Outage`, `Hang`, `Recover`, `Break` | the cache and the network |

## Left out

- Expire Intervals too short for an unanswered probe: a refresh and the transaction deadline must fit. The draft only requires Expire to be larger than Refresh and Retry.
- A Cache Reset that answers no query, or a second one for the same query. PDUs do not name their query, so if one crosses a Serial Query, the client takes the answer to that query as the answer to its Reset Query. Caches send Cache Reset only in response to a Serial Query (§5.6 of the draft).
- A version 2 cache replaced by a version 1 cache that does not send error 4. The client keeps its version 2 state and data until they expire, and the model accepts that expiry.
- The kinds of malformed PDU. A Prefix PDU of the wrong length flushes; `malformed` stands for the others in an incremental update, such as an unordered ASPA provider list or a PDU of another version, also as the first answer on a connection. A refused whole table is left out: the client keeps its data and asks again, as after a lost connection. The codec and client tests cover the PDUs themselves.
- Two provider lists for one customer. An ASPA record is a single element here; the unit tests in `crates/rpki/src/aspa.rs` cover replacement and merging.
- Record, byte and total budgets, timers that change with an End of Data, and a session ID that a cache uses again for other data.
- Panics in the client and in a removal. Connections that hang while they are being set up; the model fails them at once.
- What the RIB does with a published table, and whether it reaches the RIB.
- Time finer than a tick. Steps that are due take no time, except in the manager.
