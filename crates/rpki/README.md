# rustbgpd-rpki

RPKI origin validation, ASPA path verification, an RTR protocol client, and
multi-cache table management for Rust applications.

Part of [rustbgpd](https://github.com/lance0/rustbgpd). Requires Rust 1.95 or
newer. Release-by-release crate changes are recorded in the
[changelog](CHANGELOG.md).

## What this crate provides

- **VRP table** — a synchronous, immutable `VrpTable` for RFC 6811 origin
  validation plus a deterministic, 256-row-bounded covering-VRP diagnostic.
  Paged listing uses `VrpTable::list_page`, with `VrpListPage`, `VrpListMatch`
  and `VRP_LIST_SCAN_BUDGET`.
- **RTR client** — an asynchronous client that prefers the ASPA-capable
  protocol v2 shape and falls back to RFC 8210 version 1 when the cache
  rejects v2, or when it closes the connection, answers at a lower version, or
  leaves the query unanswered until the transaction deadline before accepting
  v2. Before a cache accepts v2, or after a prior fallback cleared the v2
  epoch, those failures can trigger that fallback; while a v2 epoch is held,
  only error code 4 does. After a fallback it tries v2 again at the first
  refresh at least one hour later, or sooner if held data expires first; a
  refused probe returns to v1 and keeps the held data. Version 2 rejects IPv4
  and IPv6 Prefix PDUs with nonzero host bits as corrupt data; RFC 8210 v1
  continues to accept those host bits. Prefix PDUs with a wrong PDU length
  (the fixed 20- or 32-octet sizes) or an invalid prefix-length or max-length
  share the same fatal code-0 flush disposition on either version.
  `RtrClientConfig::max_expire_interval` adds an
  optional operator freshness ceiling: it clamps both the configured
  `expire_interval` and a cache-advertised End of Data expire down, never raises
  a lower value, and when unset adds no ceiling of its own: the configured
  interval is limited only by the §6 bounds below, and cache-advertised values
  only by the protocol ceiling. The crate exports the
  RFC 8210 two-day ceiling as `RTR_EXPIRE_MAX_SECS` (`172800` seconds).
  Starting with `0.10.0`, each client charges the records it holds (VRPs plus
  ASPA provider ASNs) against a per-cache cap and a `RecordBudget` shared
  through `RtrClient::with_record_limits`. The defaults are
  `DEFAULT_MAX_CACHE_RECORDS` (4000000) and `DEFAULT_MAX_TOTAL_RECORDS`
  (10000000). A transaction that would exceed a cap is refused while it is
  decoded. `RtrClient::run` handles `RtrError::RecordLimit` internally.
  Use `with_record_limit_observer` to learn which cap was exceeded.
  The client keeps the cache's last accepted data and sends a Reset Query
  next. Queued announcements count against both limits, and queued
  withdrawals against the shared limit. After each update `VrpManager`
  charges only distinct VRPs and the current ASPA providers per cache.
  Allow room in the shared budget for both copies during a full refresh.
  Starting with `0.3.1`, `RtrClient::new` checks the configured timers
  and logs a warning when it changes one. The constructor sets no upper bound
  on refresh; End of Data keeps it below the expiry interval before first use.
  A zero `refresh_interval` or
  `retry_interval` becomes 1 second, a zero `expire_interval` or
  `max_expire_interval` becomes 600 seconds, and either expire value above
  172800 seconds is capped there. A non-zero expire value below 600 seconds is
  kept, because expiring early is safe. Earlier releases used these values
  as given: a zero refresh or retry polled or reconnected with no delay, and a
  zero expire could expire the table at the End of Data that delivered it.
  Starting with `0.3.2`, a `retry_interval` above the §6 maximum of 7200
  seconds is also capped there; earlier releases could otherwise leave a cache
  that was down at startup without any reconnect attempt.
- **ASPA path verification** — a synchronous `AspaTable` plus role-aware path
  verification.
- **Multi-cache merge** — a `VrpManager` that merges retained contributions
  from multiple RTR caches and publishes immutable VRP and ASPA snapshots. A
  `CacheInventoryAttachment` connects them: `VrpManager::new` takes the
  attachment, each `RtrClient::new` takes a clone of its update handle, and
  its bounded query handle reads the per-cache inventory. One
  `mpsc::Sender<ValidationTableUpdate>` passed to `VrpManager::new` carries
  VRPs, ASPAs, or both, so install both halves in one step; `with_aspa_tx` is
  gone, and a manager reports ASPA changes even if you use only VRPs. This is
  the only update path; the plain `VrpUpdate` channel of earlier releases is
  gone (see
  the [changelog](CHANGELOG.md) for the migration).
  Starting with `0.12.2`, `VrpManager::with_record_observer` reports each
  cache's retained record counts after every accepted full table or delta, and
  whether the total is still more than 2% below its count before a drop. A
  flush or expiry clears that comparison.

The standalone crate does not select BGP best paths or evaluate rustbgpd policy
statements. In the daemon, `rustbgpd-policy` exposes validation match conditions
and `rustbgpd-rib` can rank paths by these validation results when configured;
those are workspace integrations, not capabilities supplied by this package.

The crate's direct dependency set is `rustbgpd-wire`, `smallvec`, `socket2`,
`thiserror`, `tokio` (only `io-util`, `macros`, `net`, `sync`, `time`), and
`tracing`. `VrpTable` and `AspaTable` construction and lookups are synchronous
and do not require starting a runtime; applications running `RtrClient` or
`VrpManager` enable their own Tokio runtime feature (`rt` / `rt-multi-thread`).

## Usage

Origin validation uses prefix and validation-state types from the independently
published wire crate, so depend on the wire version this release pairs with:

```toml
[dependencies]
rustbgpd-rpki = "0.13.0"
rustbgpd-wire = "0.31.0"
```

To build against a source checkout instead, take both crates from the same
checkout:

```toml
[dependencies]
rustbgpd-rpki = { path = "../rustbgpd/crates/rpki" }
rustbgpd-wire = { path = "../rustbgpd/crates/wire" }
```

```rust
use std::net::{IpAddr, Ipv4Addr};

use rustbgpd_rpki::{VrpEntry, VrpTable};
use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

let table = VrpTable::new(vec![VrpEntry {
    prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
    prefix_len: 24,
    max_len: 24,
    origin_asn: 64_496,
}]);
let route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));

assert_eq!(table.validate(&route, 64_496), RpkiValidation::Valid);

let covering = table.covering_vrps(&route, 64_496, 256);
assert!(covering.rows[0].authorizes);
assert_eq!(covering.omitted, 0);
```

Run the same example from the repository root:

```sh
cargo run -p rustbgpd-rpki --example origin_validation
```

Applications that run `RtrClient` or `VrpManager` run them inside Tokio tasks
the application spawns. `RtrClient::run` loops until aborted, and
`VrpManager::run` consumes `self` and exits once every `CacheUpdateHandle`
clone is dropped. Query live per-cache status through
`CacheQueryHandle::list()`.

## Protocol support

| Specification | Implemented scope |
|---|---|
| RFC 1982 | Serial-number ordering for incremental RTR epochs. |
| RFC 9582 (obsoletes RFC 6482) | Validated ROA Payload prefix, maximum-length, and origin-AS semantics. |
| RFC 6811 | `Valid`, `Invalid`, and `NotFound` origin validation over every covering VRP. |
| RFC 8210 | RTR version 1 client and PDU codec, including serial/reset synchronization and expiry. |
| `draft-ietf-sidrops-8210bis-32` | Scoped RTR version 2 support for ASPA records, with v1 fallback. Router Key PDUs are decoded, framing-checked and ignored; BGPsec path validation is not implemented. |
| `draft-ietf-sidrops-aspa-verification-34` | Role-aware upstream/downstream ASPA path validation for IPv4 and IPv6 unicast. |

RTR cache connections use plain TCP by default; an embedding daemon can open them
through its own dialer (`RtrClient::with_dialer`) to install TCP MD5 or TCP-AO
before connect. TLS and SSH transports are not implemented.
Transactions are bounded by time, record count, and byte count; validated data
is retained across reconnects until replacement or expiry. A corrupt Prefix
PDU, a conflicting session ID in an unsolicited or duplicate response, or a
fatal Error Report from the cache flushes that cache's data at once. After a
changed session ID in the answer to a Serial Query, or Error Report code 0,
the client keeps the data and sends a Reset Query.

## Public API boundary

The crate-root facade exports the primary application surface:

- `VrpEntry`, `VrpTable`, `CoveringVrp`, `CoveringVrps`,
  `MAX_COVERING_VRPS`, `VrpListMatch`, `VrpListPage`, `VRP_LIST_SCAN_BUDGET`,
  `AspaRecord`, and `AspaTable`
- `AspaInvalidHop`, `AspaVerificationResult`, and `ValidationSnapshot`
- `rpki_origin`, which resolves the RFC 6811 §2 origin ASN of an `AS_PATH`
- `RtrClient`, `RtrClientConfig` (`#[non_exhaustive]`; build with
  `RtrClientConfig::new(server_addr)`), `RTR_EXPIRE_MAX_SECS`,
  `RecordBudget`, `RecordLimitKind`, `DEFAULT_MAX_CACHE_RECORDS`, and
  `DEFAULT_MAX_TOTAL_RECORDS`
- `CacheInventoryAttachment`, `CacheUpdateHandle`, `CacheQueryHandle`,
  `CacheList`, `CacheState`, `AcceptedCacheState`, and `CacheQueryError`,
  which connect `RtrClient`s to a `VrpManager` and serve its atomic
  accepted-epoch inventory
- `VrpManager`, `ValidationTableUpdate`, `RpkiTableUpdate`, and
  `AspaTableUpdate` (`changed_customer_asns: Option<HashSet<u32>>`)

The public modules are also part of the public API. They expose the advanced
ASPA helpers (`ProviderAuth`, `verify`, `verify_detailed`, `verify_upstream`,
`validation_context`),
the raw RTR PDU codec (`RtrPdu`, its version constants, `RtrDecodeError`, and
`RtrEncodeError`), the client-side `RtrError`, and the module-qualified forms
of the facade types. Publishing `0.1.0` froze all of those public paths for
the `0.1.x` compatibility line; they are not merely internal implementation
details.

## Compatibility

This is an alpha `0.x` crate. Backward-compatible fixes and additions use patch
releases within a compatibility line. Breaking public API changes or an
incompatible public wire-type dependency require the next `0.x` minor version.
`rustbgpd-rpki` 0.13 pairs with `rustbgpd-wire` 0.31 and `rustbgpd-fsm` 0.18;
upgrade the three crates together when exchanging public wire types. Each
release's changes, including the wire line of every earlier version, are in the
[changelog](CHANGELOG.md).

## Enum exhaustiveness

Starting with `0.3.0`, these public enums have explicit evolution contracts:

| Enum | Policy | Reason |
|---|---|---|
| `rtr_codec::RtrPdu` | `#[non_exhaustive]` | The protocol PDU set can grow. |
| `rtr_codec::RtrDecodeError` | `#[non_exhaustive]` | Decoding diagnostics can grow. |
| `rtr_codec::RtrEncodeError` | `#[non_exhaustive]` | Encoding diagnostics can grow. |
| `rtr_client::RtrError` | `#[non_exhaustive]` | Client failure diagnostics can grow. |
| `aspa::ProviderAuth` | Exhaustive | A lookup finds a provider, finds a non-provider, or lacks an attestation. |
| `VrpListMatch` | Exhaustive | A prefix filter selects VRPs that cover the prefix, or VRPs at or below it. |
| `RecordLimitKind` | Exhaustive | A refused transfer exceeded either the per-cache cap or the shared total. |

`AcceptedCacheState`, `CacheState`, `CacheList`, `ValidationTableUpdate`,
`RpkiTableUpdate`, `AspaTableUpdate`, `ValidationSnapshot`, and
`RtrClientConfig` are `#[non_exhaustive]` starting with `0.13.0`: include `..`
when destructuring. Build a configuration with `RtrClientConfig::new`, then
assign any other field. The three update types and the snapshot also have a
`new`; the cache state types have no public constructor. `CacheState` and
`CacheList` are returned only by `CacheQueryHandle::list`, and
`VrpManager::with_record_observer` passes `Option<AcceptedCacheState>` to its
observer.

The four attributes are on enums, not their variants. Existing unit, tuple,
and struct variants remain directly constructible, with the same field access.
Downstream matches must include a fallback for future variants. For example:

```rust
use rustbgpd_rpki::rtr_codec::RtrDecodeError;

fn needs_more_bytes(error: &RtrDecodeError) -> bool {
    match error {
        RtrDecodeError::Incomplete => true,
        _ => false,
    }
}
```

Treat an unfamiliar error as an error, and give unfamiliar PDUs an explicit
unsupported-case policy in a custom protocol consumer. A wildcard is not a
reason to treat unknown data as valid. The `0.10.0` release adds the
`RtrPdu::RouterKey` variant (RFC 8210 §5.10; decoded, framing-checked and
ignored by the client) and the `RtrError::RecordLimit` variant for the record
limits. Both enums were already `#[non_exhaustive]`, so downstream matches
already carry a fallback arm.

Adding these attributes breaks exhaustive matches accepted by `0.2.x`, including
irrefutable destructuring of the single `RtrEncodeError` variant. The change is
part of the `0.3.0` compatibility boundary. Future variants of these four enums
can be added in a `0.3.x` patch release; changing existing variant fields still
requires a breaking release. Adding variants to `ProviderAuth`,
`VrpListMatch` or `RecordLimitKind` also remains a breaking change.

## License

MIT OR Apache-2.0
