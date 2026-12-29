# rustbgpd-rib

RIB data structures and best-path selection for rustbgpd.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

## Architecture

Single-task ownership — `RibManager` runs as one tokio task with no
`Arc<RwLock>`. All RIB mutations flow through an `mpsc` channel as
`RibUpdate` messages.

The daemon installs a bounded `RibSummaryQuery` lane for the RIB portion
of neighbor status. During synchronous export-policy replacement, rollback
and dataset reevaluation, the command's named peers and the members of their
source and destination update groups retain their entry rows. Other peers
show current state at dispatch. Group comparisons use entry memberships and
keys if both peers are captured, and current memberships and keys otherwise.
Nested helpers share their command's view. After
completion, reads use current actor state. The temporary projection stores
neighbor rows and comparison inputs. Export policy term hits use the
separate [published roster](../../docs/adr/0136-owner-published-counter-reads.md).

On the daemon's multi-thread runtime, a `block_in_place` scope hands the
executor to sibling tasks so completed replies can run during synchronous
RIB work. Current-thread embedders retain synchronous execution. General
route queries and mutations stay queued.

Initial table export also services the dedicated readiness lane at bounded
checkpoints through inventory, replay, staging, commit, and owned route cleanup.
The exact Loc-RIB count remains fixed because this work only changes outbound
state. The same executor handoff lets health replies complete during export;
standalone export leaves general and summary queries and mutations queued.
Nested export retains the existing owner’s per-peer read boundary, age, and
stalled-transition verdict. This covers initial registration. Family replays
take the same owner: peer ROUTE-REFRESH responses, deferred refresh retries,
outbound prefix-limit recovery and operator outbound replay.

Selection-deferral release and collision-failback staging also service readiness
through inventory, selection, outbound staging, and temporary-key cleanup. The
actor retains exclusive ownership and preserves family gate, ledger, and EoR
ordering. Unlike outbound-only replacement, unicast selection changes Loc-RIB;
readiness refreshes its exact count after each complete prefix mutation.
IPv4 and IPv6 unicast release in batches of at most 1,024 prefixes. Route
input, timers and reads that do not need unicast routes are admitted between
batches; snapshot reads that would show a half-released unicast table wait
until it finishes. Every other family releases in one synchronous operation,
and general and summary reads and queued mutations stay fenced until it
finishes. See the [RIB lifecycle](../../docs/reference/rib-lifecycle.md#restart).
A synchronous release that runs longer than 30 seconds fails readiness closed
under the `RIB route selection stalled` reason, with readiness waits recorded
under the `route_selection` seam, until the release finishes.
These checkpoints bound repeated work between probes; they are not a
universal wall-clock guarantee for arbitrary route or peer counts. Individual
best-path computations, collection allocation/sorting, and ORR topology/SPF
work remain synchronous; checkpoints do not preempt those operations.

Capture completes before summary service starts, and exact-export rejection
counts can require route-overlay scans. This mechanism does not by itself prove
a latency bound at every scale. Peer-manager/session fields in the same RPC are
independent observations; no fleet-wide atomic snapshot is implied.

### Map growth and checkpoint boundaries

Large maps with checkpointed writers use `ShardedMap`: after 16,384 entries,
an insertion grows one of 16 hash tables instead of rehashing the complete map.
The split itself moves at most 16,384 entries. This bounds the amount of data
rehash moves; it does not guarantee a fixed elapsed time for every insertion.
Maps that only fill an empty snapshot can instead reserve their known upper
bound before the walk. Retirement must retain its per-entry checkpoints.
Per-receiver EVPN Adj-RIB-Out tables keep route bodies in a `RouteSlab`
behind a `ShardedMap` handle index; labeled-unicast Adj-RIB-Out tables keep
route bodies in bounded 4,096-slot `RouteSlab` chunks behind `ShardedMap`
handle and prefix-path-ID indexes so table growth moves handles, free lists
stay bounded per chunk, emptied chunks release promptly (keeping at most one
warm empty chunk), and retirement walks live index entries rather than vacant
slots.

The update-group and manager inventory has these boundaries:

| Map or set | Growth and walk handling |
| --- | --- |
| Group `source_attrs` | Sharded; both route deltas and source-tag transitions use the same writer. Passthrough groups keep the map empty. |
| Group `runner_up` | Sharded; no full-table reservation of route values for groups without exception lanes. |
| Group RFC 7947 control index (`rs_tagged`, `rs_all`, `rs_named` and its per-ASN sets) | Sharded; maintained only while an rs-control member is in the group, written per staged key between checkpoints, collected for a joining member's seed one checkpoint per visited key, and retired per entry when the last such member leaves or the group retires. |
| Group `policy_filtered` | Sharded outer prefix map; the existing checkpointed writer replaces each affected prefix's candidate denials. |
| Group `vpn_policy_denied` | Sharded; remove affected keys directly, then insert denials between checkpoints. |
| Route slabs (Adj-RIB-In, Adj-RIB-Out, group table) | Each segment holds up to 4,096 slots. Growth can move at most one segment per table, even when many receivers fill together. Initial unicast estimates reserve at most one segment. Batch reserves and releases checkpoint between segments. The prefix trie and `Self_` flags still double inside one insert. |
| Regroup snapshot `next_hop_overrides` | On the first override, reserve the table's override count plus exception-lane entries, before filling the empty map. Snapshots without overrides allocate nothing. |
| Policy-transition prestage `failed` and `tagged` | Sharded; bounded inventory slices and dirty-key reconciliation retain checkpoints, including retirement. |
| Group `inventory_log` and its dirty-key union | Logs are sharded and retire between checkpoints. The empty union reserves the union of both logs, counting keys churned in both groups once, before checkpointed insertion. |
| `ExportMemo.entries` | Sharded; full-table export callers already checkpoint per route or candidate. Distinct source attribute allocations can fill the map. |
| Unicast export results | On a memo miss, distribution and group builds probe four weak slots for an equal modified set from an earlier pass. This index is separate from the strong ingest and EVPN table. Hits skip the probe: if an earlier peer's FlowSpec export populated the memo during resync, unicast reuses that result within the pass but can miss sharing across passes. |
| VPN, labeled unicast, RTC and BGP-LS export results | These families use the same weak index as unicast, not a separate allocation per family. Single-key updates probe it directly. Multi-key staging remembers at most one page of modified rows for one target at a time, including Add-Path candidates. A collision can cost sharing, never change the exported value. |
| BoRR `refresh_stale_*` | All seven inventories are sharded. The snapshot caller holds executor/readiness ownership and checkpoints every visited input and old snapshot key, including excluded routes and retained sibling families. |
| LLGR `*_llgr_stale_local_tags` | Sharded. Promotion and mixed-family purges checkpoint every visited route and vacant unicast slab slot, removal, mutation/interning and scratch retirement under the changing-count readiness owner. Empty affected sets reserve GR-stale identity counts only for transitioning families before filling; selection, distribution and intern cleanup retain the same owner. GR entry, End-of-RIB stale resolution from either phase, and GR expiry without LLGR hold the same owner through every mark, clear and purge walk (vacant slab slots included), with affected sets reserved from table sizes or maintained GR-stale counts. LLGR stale-time expiry holds the same owner through its purge, which also visits vacant slab slots, and through the affected sets, which are reserved from the expiring families' LLGR-stale counts. A cached ORR page topology is retired under the timer's owner. A BGP-LS change with ORR configured rebuilds ORR under that owner: the inventory scan, including peers without BGP-LS routes, topology construction and lookup comparison, vantage resolution, SPF, signature sorting and retirement of the replaced state all checkpoint, and their collections are reserved before filling. |
| Selection-deferral identity sets | The six non-unicast ledgers (FlowSpec, EVPN, VPN, labeled unicast, BGP-LS and RT-Constrain) are sharded. The unicast ledger is an ordered set, because the paged unicast release seeks through it across turns. Recording owns readiness or reuses the caller's owner, with callbacks before input filtering, duplicate checks and overflow skips, including EVPN/RTC; an empty input opens no owner. Family release retains per-key and allocation retirement checkpoints. Each non-unicast family gathers its Adj-RIB-In, overflow Loc-RIB and ledger keys in a sharded staging map, then moves them one at a time into a set reserved at their exact count, so no checkpoint slice rehashes more than one shard; logical byte charges and sticky overflow clear only after the complete family release. |
| First outbound-limit admitted-set installation | The actual Apply command owns readiness through preflight, allocation, inventory fill and retirement. Each typed set reserves the smaller of the shared table's distinct prefix count for its own AFI and the limit before the pre-exclusion route walk; removal retires each retained prefix between checkpoints. Regroup uses the same reserved collector. |
| `current_policy_filtered_routes` temporaries | Initial, refresh, distribution and transition replay writers allocate from existing identities plus the exact incoming candidate count. Growth rebuilds a fresh set with per-key checkpoints; input transfers and retirement retain the caller's readiness owner. Prefix cardinality does not bound multipath identities. |
| Retained `policy_filtered_routes` | One per-target prefix map holds exact source/path rejections: one identity inline, a set only for two or more. Refresh walks the smaller of the touched scope and the retained buckets, and a dirty resync includes the retained prefixes; candidate transfers, populated-set growth, sorting and peer cleanup retain readiness checkpoints. |

When the last strong reference drops, the attribute vectors are freed and
`bgp_rib_export_attr_sets` stops counting the set. The weak index has no
sweep. With every slot expired, it can retain **22.01 MiB per RIB manager**
on x86-64 with jemalloc: 262,144 × 80-byte `Arc` blocks (64-byte `AttrSet`
plus reference counts), 512 × 4 KiB pages and an 8 KiB directory. Slot reuse
releases the old block. This bounds allocation bytes, not process RSS.

Production-writer growth regressions cover the sharded maps and the route slab
above. A build with `bench-internals` can trace source-attribute and group-table
capacity changes with `RUST_LOG=rustbgpd_rib::map_growth=trace`; each event
names the map, the before/after capacity and the write's duration. Correlate
these events with actor-turn and work-unit observations before attributing a
loaded distribution stall to a map. Passthrough groups never write
`source_attrs`, so that witness is silent for them. Full-table latency,
convergence and peak-memory qualification remain separate from the
deterministic growth checks.

## Features

- **Adj-RIB-In** — per-peer inbound route storage with stale marking
  (GR/LLGR), refresh-stale tracking (Enhanced Route Refresh), and
  per-prefix Add-Path support
- **Loc-RIB** — best-path selection per RFC 4271 section 9.1.2 with
  extensions: least-preferred stale tier at step 0 (LLGR-stale or
  `LLGR_STALE`; ordinary GR-stale keeps normal rank), opt-in RPKI
  validation (step 0.5) and ASPA path verification (step 0.7) under
  `[rpki] rank_by_validation` (in practice only Invalid ranks lower),
  always-compare MED, route reflector tiebreakers, and a
  deterministic same-peer unicast Add-Path identity tie after all BGP criteria
- **SRv6 service eligibility** — RFC 9252 service SID structure and
  family-specific transposition checks exclude unusable candidates before
  selection, Add-Path, ORR, and ECMP, while preserving received attributes.
  Unicast and EVPN explain, and VPN export explain (`ExplainAdvertisedRoute`
  with an `rd`, `rbgp rib --prefix P advertised PEER --explain --rd RD`),
  report `srv6_sid_invalid`. The bounded received VPN view
  (`ListVpnRibRoutes` with `FAMILY_ROUTE_VIEW_RECEIVED`,
  `rbgp rib vpn received PEER`) lists rows without that reason. This does not originate
  SRv6 services or install SRv6 forwarding state.
- **Adj-RIB-Out** — per-peer outbound route tracking with split horizon,
  iBGP suppression, route reflector reflection rules
- **Outbound prefix limits** — per-peer, per-family Adj-RIB-Out prefix
  ceilings with non-destructive blocking: net-new advertisements are
  held at the cap without withdrawing existing routes or resetting the
  session (ADR-0113)
- **FlowSpec** — parallel storage for FlowSpec rules (SAFI 133), with optional
  cross-RIB feasibility and retained-candidate diagnostics
- **VPN, labeled-unicast, and RT-Constrain** — parallel storage and
  distribution for VPNv4/VPNv6 (SAFI 128), labeled-unicast (SAFI 4), and
  RT-Constrain membership (SAFI 132)
- **BGP-LS and EVPN** — typed route storage, best-path selection, and outbound
  distribution for link-state and EVPN families
- **Conditional advertisement (alpha)** — advertise-if-present /
  advertise-if-absent gating of IPv4/IPv6 unicast exports to attached static
  neighbors, driven by exact condition prefixes in the Loc-RIB and enforced
  immediately before the neighbor's export policy (ADR-0137)
- **Optimal Route Reflection** — RFC 9107 BGP-LS topology, per-vantage SPF,
  and vantage-scoped next-hop cost comparison
- **Selection deferral** — RFC 4724 restarting-speaker startup gates that
  defer per-family selection until the frozen waiter roster completes or the
  configured timeout expires
- **Multi-path** — Add-Path multi-candidate distribution; unicast path IDs
  stay with a path while it is sent
- **Graceful Restart** — stale route preservation and flagging (ordinary
  GR-stale routes keep normal best-path rank), per-family EoR tracking,
  timer-based sweep, LLGR two-phase promotion with least-preferred LLGR rank

## Key types

- **`RibManager`** — event loop processing `RibUpdate` messages
- **`adj_rib_in::AdjRibIn`** — per-peer inbound route table
- **`Route`** — prefix + attributes + metadata (path_id, validation_state, stale flags)
- **`AttrSet`** — shared attributes and cached unicast best-path inputs; copy-on-write
  edits rebuild the cache, including when an edit unwinds
- **`best_path_cmp()`** — standalone comparison function (not `Ord` on `Route`)

## License

MIT OR Apache-2.0
