# Changelog

This changelog covers the independently versioned `rustbgpd-rpki` crate.
Daemon and workspace changes remain in the repository-level `CHANGELOG.md`.

## 0.13.0 - Unreleased

- **Added:** `VrpTable::list_page` returns the effective VRPs in a stable order,
  one bounded page at a time, all of them or those covering or below a prefix.
  `VrpTable::version` identifies the table that a page came from. New types
  are `VrpListMatch` and `VrpListPage`. One call examines at most
  `VRP_LIST_SCAN_BUDGET` rows, so a page can be empty and still have a `next`
  row to continue from.

- **Added:** `RtrClientConfig::with_cache_label` and
  `VrpManager::with_cache_labeler` set the configured name of a cache for log
  lines. They now have it as `cache`. `server` is the address of the latest
  connection, and for a client without a label it is unchanged.

- **Fixed:** `RtrClient` sends a Reset Query when a dialer from `with_dialer`
  reaches another address than the connection before. It sent the held
  session ID and serial, which mean nothing to another cache. It also asks the
  new address at protocol version 2 when the old one had accepted only
  version 1.

- **Fixed:** `RtrClient` removes expired data before reconnecting without
  delaying the next attempt by another retry interval. A wrong-length IPv4
  or IPv6 Prefix PDU now flushes that cache's data even when its declared
  length exceeds 65,535 octets.

- **Fixed:** Serial updates no longer exhaust the record limits over time
  when the cache's data stays the same size. Both limits release withdrawn
  VRPs and replaced ASPA providers when the manager applies the update.
  Duplicate announcements no longer accumulate charges.

- **Breaking:** `AcceptedCacheState` gains the public field
  `effective_expire_seconds`: the lifetime of the retained data from its
  accepted End of Data, after the RFC 8210 maximum and the configured ceiling.
- **Breaking:** `VrpUpdate` and `VrpManager::connected_servers` are no longer
  public. No public function took or returned a `VrpUpdate`. For the state of
  each cache, use `CacheQueryHandle::list`.
- **Breaking:** `AspaTableUpdate::changed_customer_asns` is a
  `std::collections::HashSet<u32>` with the default hasher in place of an
  `FxHashSet<u32>` from `rustc-hash`, which is no longer a dependency. If you
  look it up for many routes, copy it into a set with a faster hasher.
- **Breaking:** `AcceptedCacheState`, `CacheState`, `CacheList`,
  `ValidationTableUpdate`, `RpkiTableUpdate`, `AspaTableUpdate`,
  `ValidationSnapshot` and `RtrClientConfig` are `#[non_exhaustive]`. Add `..`
  to patterns. In place of a struct literal, call `RtrClientConfig::new`,
  which sets the RFC 8210 §6 default timers, and assign the fields that you
  want to change, or call `new` on the snapshot or on one of the update types.
  The three cache state types have no constructor.
- **Breaking:** The crate now requests `io-util`, `macros`, `net`, `sync`
  and `time` from `tokio` instead of `full`. Enable what your own code uses,
  such as `rt` or `rt-multi-thread`, in your own manifest. The crate now
  also depends directly on `socket2`.
- **Breaking:** Uses `rustbgpd-wire` 0.31. Upgrade direct wire dependencies to
  0.31, and `rustbgpd-fsm` to 0.18 if you share wire types with it.
- `RtrClient` enables TCP keepalives on its connections, removes expired data
  before the first query on a connection, and keeps sending Reset Queries after
  error code 2 (No Data Available).
- A conflicting session ID in an unsolicited Cache Response or End of Data, or
  in a duplicate Cache Response, now makes `RtrClient` send Error Report code
  0, close the connection and flush that cache's data. A changed session ID in
  the answer to a Serial Query still leads to a Reset Query, and the held data
  stays in use meanwhile.
- After a changed Serial Notify, `RtrClient` retries a full transfer even if
  the cache disconnects. A manager resync no longer hides conflicting idle
  responses.
- **Breaking:** `VrpManager` sends one `ValidationTableUpdate` for each
  change, with the VRP table, the ASPA table, or both. `VrpManager::new`
  takes one `mpsc::Sender<ValidationTableUpdate>`, and `with_aspa_tx` is
  gone. One RTR transfer can change both tables. With separate channels a
  consumer could use the new VRPs with the old ASPAs, a pair that never
  existed. Install both halves in one step. A manager now also reports ASPA
  changes even if you use only VRPs; ignore `aspas` if you do not use them.
  To upgrade, replace
  `VrpManager::new(attachment, vrp_tx).with_aspa_tx(aspa_tx)` with
  `VrpManager::new(attachment, tx)`, and read `vrps` and `aspas` from each
  update.
- `VrpManager` logs a panic in an observer as `VRP manager observer panicked;
  keeping the applied state`. Before, it logged that it continued with its
  state as before the message, although the message was already applied.
- `RtrClient` rejects RTR v2 ASPA announcements that list the customer as
  a provider with Error Report code 9. `AspaTable::new` removes AS 0 from
  the merged set when any nonzero provider exists. An AS 0-only attestation
  remains visible.
- After `RtrClient` refuses an incremental update for its content or version,
  its next query is a Reset Query. Before, it asked for the same update again
  until the held data expired. The held data stays in use meanwhile, except
  that a corrupt Prefix PDU clears it.
- While `RtrClient` holds an RTR v2 epoch, a connection that closes or gets no
  answer no longer lowers the version to v1 when a full table is due, such as
  after a Cache Reset or a changed session ID. Only error code 4 does. Before
  a cache accepts v2, or after a prior fallback cleared the v2 epoch, a
  disconnect, timeout or lower-version answer can still fall back.
- On RTR v2 sessions `RtrClient` refuses a full table that contains a
  withdrawal and sends Error Report code 0 (8210bis-32 §5.5). Before, it
  skipped the withdrawal.
- A received Error Report with code 10 (Transport Failure) no longer flushes
  the cache's data (8210bis-32 §13).
- After version negotiation, `RtrClient` answers a PDU with a version above 2
  with Error Report code 8 (Unexpected Protocol Version). Before, it sent code
  4. Decoding, the public API and the held data are unchanged.

## 0.12.3 - 2026-12-26

- `VrpTable` validation and covering-VRP diagnostics skip empty prefix-length
  buckets and narrow each populated bucket with a top-bit start index. With
  800,000 IPv4 VRPs, looking up a random route takes about 50 ns instead of
  138 ns. Verdicts, covering rows, and public signatures are unchanged; table
  memory at one million VRPs rises by about 1.6%.

## 0.12.2 - 2026-12-24

- `VrpManager::with_record_observer` reports each cache's retained counts
  and flags a drop of more than 2% at an accepted End of Data. A flush
  or expiry removes the baseline. Validation is unchanged.

- `RtrClient` logs escape RTR Error Report text to printable ASCII and cap
  each logged value at 512 bytes with a `...` cut marker. The public
  `RtrError::ServerError.text` value and its `Display` remain unchanged.
- `RtrClient` falls back to v1 when a cache leaves a v2 query unanswered
  until the transaction deadline and no v2 epoch is held. Before, it kept
  asking with v2.

## 0.12.1 - 2026-12-22

- If an hourly v2 probe fails while v1 data is still valid, `RtrClient`
  returns to v1 and waits another hour before trying v2 again.
- `RtrClient` now retries with a v1 Reset Query when a cache rejects v2
  during negotiation with a v1 Unsupported Protocol Version error (code 4).
  The client keeps previously accepted data until the v1 End of Data
  arrives or the data expires.
- An IPv4 or IPv6 Prefix PDU whose Length field does not match its fixed
  size is now fatal corrupt data: `RtrClient` flushes that cache's held data
  and serial state and resynchronizes with a Reset Query, instead of keeping
  the previous table.
- `VrpManager` no longer publishes a full table or serial update that expired
  before it was applied. It removes that cache's data and asks for a full
  table instead.
- `RtrClient` now returns `RtrError::TransactionTimeout` when a response
  finishes after the transaction deadline, instead of publishing it.

## 0.12.0 - 2026-12-20

- **Breaking:** validation methods now use wire 0.30 types, including
  `Prefix` and `RpkiValidation`. Upgrade direct `rustbgpd-wire` dependencies
  to 0.30 and `rustbgpd-fsm` to 0.17 if you share wire types with it.
- On an empty serial update for an existing cache, `VrpManager` advances
  the accepted epoch and expiry without rebuilding the VRP and ASPA tables.
  As before, the first accepted table publishes even if it is empty.
- `RtrClient::with_record_limit_observer` reports each session refused for
  exceeding a record limit. `RecordLimitKind` names the limit.

- `VrpTable::validate` and `VrpTable::validate_origin` now refuse to match an
  AS0 VRP against origin AS `0` (RFC 6811 §2), returning `Invalid` whenever a
  covering VRP exists so validation agrees with `VrpTable::covering_vrps`.
- `RtrClient` now treats IPv4/IPv6 Prefix and ASPA payload PDUs arriving before
  `CacheResponse` on a fresh transaction as a protocol violation
  (`RtrError::ProtocolViolation`), tearing down the session without publishing
  a partial table while retaining previously held data. Stale payload PDUs
  arriving after an in-transaction `CacheReset` or serial-regression restart
  continue to be dropped on PDU boundaries until the replacement
  `CacheResponse`.
- `RtrClient` Error Report encoding now embeds at least `min(8, buffered)`
  octets of an offending frame so corrupt length fields below 4 still meet the
  8210bis §5.8 four-octet minimum, and omits Error Code 10 (`Transport Error`)
  on `RtrError::TransactionTimeout` when the session runs below RTR version 2
  (8210bis §12).

## 0.11.0 - 2026-12-11

- **Breaking:** validation methods use wire 0.29 types, including `Prefix`
  and `RpkiValidation`. Upgrade direct `rustbgpd-wire` dependencies to 0.29.

- Added `rpki_origin` and `VrpTable::validate_origin` to resolve and validate
  RFC 6811 §2 route origins (including mapping absent/empty `AS_PATH` to an
  optional speaker `own_as` for iBGP/local routes and treating `AS_SET`-final
  or empty eBGP paths as origin `NONE`).
- **Behavior change:** `ValidationSnapshot::validate_rpki(prefix, None)`
  previously always returned `NotFound` and now delegates to
  `VrpTable::validate_origin(prefix, None)`, returning `Invalid` whenever a
  covering VRP exists (RFC 6811 §2 origin `NONE`). Callers that previously
  passed `AsPath::origin_asn()` should switch to `rpki_origin`.

- `VrpTable::validate` binary-searches each covering group's auth vector
  for the origin instead of scanning every entry, and
  `VrpTable::covering_vrps` bulk-counts the non-authorizing tail once its
  bounded row set is full. Results are unchanged, including for
  duplicate origins with different max-lengths (one differential test
  pins exact row and omitted equality against the previous scan on
  randomized tables). No public API changes.

- `RtrClient::with_record_limits` raises the per-transaction record cap
  with the configured per-cache cap when that cap exceeds the
  4,000,000-record default: a `max_records_per_cache` above the default
  could previously make a cache refuse a transaction of
  `MAX_TRANSACTION_RECORDS + 1` records, higher than the cap the
  operator configured. The wire-byte budget (256 MiB) still backstops
  the raise, and how early it binds depends on the PDU mix: at most
  22M records fit in it (the 12-byte ASPA withdrawal PDU, the
  smallest), and larger PDUs hit it sooner (8.4M of the 32-byte IPv6
  Prefix PDU), so a 9M-record transaction can still fail on bytes
  with a 10M cap. No public API changes.

### Removed

- **Breaking:** the plain `VrpUpdate` channel between `RtrClient` and
  `VrpManager` is removed, and the cache-inventory attachment is the only
  update path. `RtrClient::new(config, handle)` takes the
  `CacheUpdateHandle`, `VrpManager::new(attachment, rib_tx)` takes the
  `CacheInventoryAttachment`, and both `with_cache_inventory` methods are
  gone. A client queueing updates on the plain channel kept no record charge
  for them; every queued update now carries its charge to the manager. The
  manager stops when every update handle is dropped. `VrpUpdate` stays
  public, but no constructor or channel takes it.

  Migration: replace
  `RtrClient::new(config, vrp_tx).with_cache_inventory(handle)` with
  `RtrClient::new(config, handle)`, and
  `VrpManager::new(update_rx, rib_tx).with_cache_inventory(attachment)` with
  `VrpManager::new(attachment, rib_tx)`, taking both from
  `CacheInventoryAttachment::new(servers)`. A consumer that read `VrpUpdate`s
  from the plain channel itself should read the merged `RpkiTableUpdate` and
  `AspaTableUpdate` snapshots from a `VrpManager` instead. Data from a cache
  not listed in the attachment is still merged, without an inventory row.

## 0.10.1 - 2026-11-15

- Add the hidden `VrpManager::with_test_precommit_panic_on` fault hook for
  daemon integration tests. It is disabled by default and injects one panic
  before a selected metadata-bearing data update is staged. It is not an
  operator setting and must not be enabled in a running service.

- `RtrClient::run` recovers from a panic while it connects or runs a session.
  The panic is handled as a lost session: the held data and its expiry are
  kept, the manager is told the cache disconnected, and after the retry
  interval the client reconnects and resynchronizes with a Reset Query.
  Previously the panic ended the client's task, and the data it had
  delivered was never expired. The additive `RtrClient::with_restart_observer`
  is called once per recovered panic.
- `VrpManager::run` with a `CacheInventoryAttachment` recovers from a panic
  while it handles one message. Every update is built before any of it is
  installed, so the per-cache data and the distributed tables are as before
  the message. A cache whose full table or serial delta was lost keeps its
  previous data and is asked for a full table: its `RtrClient` sends a Reset
  Query after the retry interval, the manager drops that cache's serial
  deltas until the table arrives, and it drops the held data itself at the
  expiry of the last End of Data it applied. A lost flush or expiry is
  carried out again. The additive `VrpManager::with_fault_observer` is called
  once per recovered panic and `VrpManager::with_resync_observer` when a
  cache starts and stops waiting for its full table. Updates on the legacy
  `VrpUpdate` channel are not covered.
- A full table that replaces a cache's previous one, and the removal of a
  cache's data, now carry a delta in `RpkiTableUpdate::delta` and
  `AspaTableUpdate::changed_customer_asns`. The VRP delta is exactly the
  entries that joined or left the merged table (an entry another cache still
  holds is not in it); the ASPA set is the customers whose record changed in
  that cache. Previously both were `None`, which asks consumers for a full
  revalidation. A cache's first table is still `None`.
- A panic in any `VrpManager` observer is counted as a fault and costs only
  that notification; it no longer ends the manager or marks a cache for
  resynchronization.

## 0.10.0 - 2026-11-08

- Recheck the held data expiry while applying buffered RTR PDUs. An End of
  Data processed at or after the captured expiry ends the transaction and
  flushes that cache's VRPs and ASPAs instead of renewing expired data.
  Both incremental and full responses use the existing expiry path.

- Decode the RTR Router Key PDU (type 9, RFC 8210 §5.10) into the new
  `RtrPdu::RouterKey` variant, and encode it. The client ignores it, because
  it does not validate BGPsec paths. Previously the codec rejected type 9 as an
  Unsupported PDU Type, so a cache serving BGPsec router keys (StayRTR does by
  default) failed every transaction that carried one, and the client never
  accepted that cache's VRPs or ASPAs. Framing is checked: the PDU must hold
  the 20-octet SKI and AS number, and the SubjectPublicKeyInfo's DER length
  must fill the rest exactly. `RtrPdu` is already `#[non_exhaustive]`, so the
  new variant is additive.
- Bound the RPKI records an `RtrClient` holds. `RtrClient::with_record_limits`
  takes a per-cache cap and a shared `RecordBudget`. Records (VRPs plus ASPA
  provider ASNs) are charged while a transaction is decoded. A transaction that
  would exceed either cap ends the session with the new
  `RtrError::RecordLimit`, publishes nothing, and keeps the cache's last
  accepted data. The next query is a Reset Query. With
  `RtrClient::with_cache_inventory`, the charge travels with each accepted
  update: it stays charged while the update waits for `VrpManager`, and the
  manager releases it when that cache's data is replaced or removed. Without
  the inventory attachment, the client keeps the charge for its last accepted
  data, so a consumer of the plain `VrpUpdate` channel that queues updates is
  not covered. Withdrawals are charged against the total budget while their
  delta is staged or queued, and released once the manager applies it; they do
  not count against the per-cache cap.
- A full table's withdrawal lists are freed before their charge is released.
  Previously they stayed allocated, uncounted, while the update waited for a
  full `VrpManager` queue. `RpkiTableUpdate` and `AspaTableUpdate` snapshots
  are merged copies and are not charged: a consumer that queues them should
  keep its queue short or coalesce superseded snapshots.
- A second Cache Response inside one RTR response now ends the transaction as
  a protocol violation. Previously it restarted collection, and nothing staged
  before it was published.
- **Behavior change:** without `with_record_limits`, a client uses
  `DEFAULT_MAX_CACHE_RECORDS` (4000000) and its own `DEFAULT_MAX_TOTAL_RECORDS`
  (10000000) budget. Previously the only limit was the per-transaction record
  budget, which reset with every serial update.
- The new API is additive, and `RtrError` was already `#[non_exhaustive]`.
- `VrpManager` keys each cache's VRPs by the canonical prefix, with host bits
  cleared, as validation already does. RTR v1 accepts Prefix PDUs with host
  bits set. A withdrawal sent in canonical form could miss its host-bit
  announcement and leave that VRP authorizing the prefix, and one VRP sent both
  ways counted twice.
- A cache that answers the v2 query at a lower version during §7 negotiation is
  no longer sent a fatal Error Report code 8. That code is for a version that
  differs from a negotiated one. The client now closes the connection and
  reconnects at the lower version, as 8210bis §7 allows.
- Enforce the RTR expire interval (RFC 8210 §6) while a query is in flight and
  while a reconnect is connecting. Previously the expiry was checked only while
  the session sat idle and between retries, so a cache that accepted a query and
  stalled kept expired data published until the 5-minute transaction deadline,
  and a hung connect kept it indefinitely. The bound covers query writes as
  well as reads, so a cache that stops reading cannot hold a query write, and
  the expired data, past the deadline.
- A v1 session that the client fell back to from v2 now reconnects to probe
  v2 again at its first refresh at least an hour after the fallback (8210bis
  §7: each session opens at the highest version, and the version changes only
  on a new connection). Previously any failure before the first End of Data,
  such as one connection reset, kept the cache at v1, without ASPA, for the
  life of the process. A probe the cache refuses falls back to v1 at once and
  keeps the held v1 data and serial. Only a closed connection or a lower
  version byte before the cache answers counts as a refusal, besides error
  code 4. A PDU at the probed version that fails to decode, such as a corrupt
  Prefix PDU, shows the cache speaks that version: it ends the session under
  its own §12 handling, flushing the held data where that applies, before or
  after the Cache Response.
- Move to wire `0.28.0` for IPv4/IPv6 VPN FlowSpec (`Safi::FlowSpecVpn` and
  the new `MpReachNlri`/`MpUnreachNlri` fields). Upgrade wire 0.28, FSM 0.15
  and RPKI 0.10 together.

## 0.9.0 - 2026-11-01

- Move to wire `0.27.0` for the direct target-IP FlowSpec actions and typed,
  lossless IPv6 extended communities (attribute 25). There is no independent
  verifier or RTR change. Upgrade crates exchanging public wire types together:
  wire 0.27, FSM 0.14 and RPKI 0.9.

## 0.8.1 - 2026-10-24

- Documentation only: document the cache inventory contract
  (`CacheInventoryAttachment`, `CacheQueryHandle`, `CacheState`,
  `AcceptedCacheState`, `CacheList`, `MAX_CACHE_ROWS`), including that
  `CacheQueryHandle::list` has no internal timeout and that query senders
  alone do not keep the manager running, and the ASPA record and verdict
  fields (`AspaRecord`, `AspaInvalidHop`, `AspaVerificationResult`). Warn on
  undocumented public items (`#![warn(missing_docs)]`). No public item,
  signature or verifier/RTR behavior changes.

## 0.8.0 - 2026-10-18

- Move the public wire dependency to 0.26. Verifier and RTR behavior and
  method signatures are unchanged. Upgrade wire/FSM/RPKI together.

## 0.7.0 - 2026-10-12

- Move the public wire dependency to 0.25. Verifier and RTR behavior and
  method signatures are unchanged. Upgrade wire/FSM/RPKI together.

## 0.6.0 - 2026-10-11

- Move the public wire dependency to 0.24. Existing verifier and RTR behavior
  and method signatures are unchanged. Upgrade wire/FSM/RPKI together.
- Add `VrpManager::with_end_of_data_observer`, called with a configured
  cache's address and `Some(instant)` after each accepted End of Data, the
  monotonic instant `AcceptedCacheState::age_seconds` counts from, or `None`
  when a flush or expiry drops the retained contribution. An ordinary
  disconnect does not call it. Additive; existing observers are unchanged.

## 0.5.0 - 2026-10-03

- Move the public wire dependency to 0.23 for typed Type 6 SMET support.
  Upgrade crates exchanging public wire types together. No additional
  RPKI verification or RTR behavior changes.

## 0.4.0 - 2026-09-27

- Move the public wire dependency to 0.22. Upgrade dependencies that
  exchange wire types together; verifier and RTR method signatures are
  unchanged.

- Documented `RtrClientConfig::max_expire_interval` when unset: it adds no
  ceiling of its own, so the configured expire interval is limited only by
  the RFC 8210 section 6 bounds and a cache-advertised value only by the
  protocol ceiling. The previous wording said the configured interval was left
  unchanged. No public item or runtime behavior changed.

## 0.3.2 - 2026-09-23

- `RtrClient::new` now clamps a `RtrClientConfig::retry_interval` above
  the RFC 8210 §6 maximum of 7200 seconds down to 7200 seconds and logs a
  warning. Retry paces reconnects before any End of Data can lower it, so
  a larger value parked the first reconnect at tokio's far-future deadline
  and the client never retried a cache that was down at startup. Values
  from 1 to 7200 seconds are unchanged. The configured-timer warning now
  reports the applied value as `bounded` (previously `raised`) with the
  message "RTR configured timer outside the §6 range, bounded".
- Publish the first accepted empty VRP and ASPA tables so operator queries
  distinguish authoritative empty data from unavailable data. Identical
  replays remain suppressed; disconnects before any acceptance remain unavailable.
- Add `VrpManager::with_connectivity_observer`, called with a configured
  cache's address and `true` or `false` when its RTR session goes up or
  down. It is independent of the readiness observer: an ordinary disconnect
  retains the cache's contribution until expiry, while a flush drops it at
  once.
- Add `AspaTable::providers`, a borrowed sorted merged-provider lookup that
  distinguishes an absent customer from a present empty set and preserves AS0.
- Add `aspa_verify::validation_context` to derive the local-role first-AS
  exemption consistently from an explicit neighbor ASN. Verification behavior
  and existing context fields remain unchanged.

## 0.3.1 - 2026-09-18

- `RtrClient::new` now raises a `RtrClientConfig::refresh_interval` or
  `retry_interval` below the RFC 8210 §6 minimum of 1 second to 1 second
  and logs a warning. A zero value previously polled the cache or
  reconnected with no delay between attempts. Values of 1 second or more
  are unchanged.
- `RtrClient::new` now bounds `RtrClientConfig::expire_interval` and a
  `Some` `max_expire_interval` to the RFC 8210 §6 range with a warning:
  zero is raised to 600 seconds and a value above 172800 seconds is
  clamped down to it. A zero previously armed expiry at the End of Data
  instant whenever the cache omitted its expire (`Some(0)` on every End of
  Data), flushing the table just fetched and reconnecting once a second,
  and a value near `u64::MAX` overflowed the expiry deadline. Non-zero
  values up to two days, including values below 600 seconds, are unchanged.

## 0.3.0 - 2026-09-13

- Prepared the wire dependency move to `0.21.0`. Public signatures expose
  wire types, so embedders exchanging those types must upgrade to the
  corresponding compatibility line together.
- Marked `RtrPdu`, `RtrDecodeError`, `RtrEncodeError`, and `RtrError`
  non-exhaustive. Downstream exhaustive matches now require a fallback;
  existing variant constructors and fields are unchanged. `ProviderAuth` and
  `VrpUpdate` remain exhaustive. No variants or runtime behavior changed.

## 0.2.0 - 2026-09-07

- Prepared the wire dependency move to `0.20.0`. Public signatures expose
  wire types, so embedders sharing them must upgrade both dependencies to the
  corresponding compatibility line.

- Added `RtrClient::with_dialer` so embedders can supply custom cache connection setup.

## 0.1.0 - 2026-08-30

- Added an optional cache-inventory attachment with separate enhanced-update
  and bounded query handles. Existing `VrpUpdate`, `RtrClient::new`, and
  `VrpManager::new` callers remain source-compatible; attached clients publish
  contribution and accepted RTR epoch metadata atomically.

- Added `VrpTable::covering_vrps` and the `CoveringVrp` / `CoveringVrps`
  result types. The helper walks only ancestor buckets, returns authorizers
  first, applies a 256-row hard cap with exact omission, and exposes the
  table's effective duplicate-collapsed VRPs without changing `validate`.
- First independent crate release with immutable VRP and ASPA tables, RFC 6811
  origin validation, role-aware ASPA path verification, a bounded RTR client,
  and multi-cache snapshot management. Its public wire-type boundary starts on
  `rustbgpd-wire 0.19.0`; there is no earlier RPKI compatibility line.
- Established the `0.1.x` public boundary across both the crate-root facade and
  the public module paths, including the raw RTR PDU codec. Breaking Rust API
  or incompatible public wire-type changes require `0.2.0`.
- Documented the Tokio runtime boundary, direct dependency set, plain-TCP RTR
  transport, supported RFC/draft scope, and the separation between standalone
  validation capabilities and rustbgpd daemon integration.
