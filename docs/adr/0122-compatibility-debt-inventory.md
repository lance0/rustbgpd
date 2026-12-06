# ADR-0122: Compatibility-debt inventory and removal schedule

**Status:** Accepted
**Date:** 2026-08-03
**Decision recorded:** 2026-08-08

## Context

rustbgpd is public alpha. The stated posture (README "Config stability" /
"API stability", `docs/v1-stable-contract.md`) is correctness over
compatibility: only the machine-pinned v1 RS/RR surface carries a
compatibility promise; everything else may change between minors with a
CHANGELOG migration note, and long-lived shims are not wanted. Despite that,
compatibility code accumulates one PR at a time — dead enum variants kept for
a schema hash, hidden CLI aliases marked "must never be removed",
rolling-upgrade fallbacks for daemons that no longer exist in any supported
deployment.

This ADR is the single inventory of that debt and its removal schedule.
Nothing is removed by this ADR; each scheduled entry lands as its own PR
against the release named here. ADR-0125 records the remaining owner outcomes:
unary Plan/Apply stays as a permanent small-candidate path, and the three
hidden `--from-file` aliases were removed in the v0.65 development cycle.

Not listed, by deliberate judgment: protocol-mandated compatibility (RFC 6793
AS4 compat attributes, RFC 8277 §2.4 compatibility field, RFC 5925 TCP-AO
key deprecation flags), rejection of deprecated third-party proto forms (gNMI
`Path.element` / `Value`), and API semantics that read as compat wording but
are really deliberate design (`page_size = 0` full snapshot, empty
`required_families` inheriting partial-intersection behavior, bare integers
as exact numeric matches). These are not debt.

## Decision

### Lifetime policy for migration aids

Unless an entry says otherwise:

- **Retired-config-key migration pointers** live three minor releases after
  the key's removal, then are deleted (the plain unknown-field error
  remains).
- **CLI/daemon rolling-upgrade fallbacks** support exactly the previous minor
  release; a fallback whose emitting daemon is two or more minors old is
  prunable without a new decision.
- Removal of anything covered by `docs/v1-stable-surface.json` additionally
  runs the blessed-surface procedure (`scripts/check-v1-stable-surface.py`
  re-bless) and gets a CHANGELOG **Removed** entry with migration steps.

### Inventory

Classifications: **remove-now** (next docs/cleanup PR, current release
window), **deprecate → vX** (scheduled removal release), **keep** (retained
with reason), **removed (vX)**, and **simplified (vX)** (completed work retained
as inventory history).

#### Config schema surface

| # | Item | What it preserves | Cost of keeping | Classification | Removal mechanics |
|---|------|-------------------|-----------------|----------------|-------------------|
| C1 | `GrpcEnforcementConfig::Legacy` enum variant (`src/config/schema.rs`). Its runtime path was removed in v0.63.0 (ADR-0064 status addendum). | The typed enum used to keep `enforcement = "legacy"` parseable solely for migration guidance. | Dead variant and validation branch. | removed (v0.65) | Typed config now accepts only `tier`. After typed failure, the loader matches only the exact semantic retired path/value and returns the paste-ready migration message; comments, unrelated strings/paths, malformed TOML, and other enum values keep ordinary diagnostics. The JSON schema and only the `GrpcEnforcementConfig` blessed digest were updated. |
| C2 | Retired-key migration pointers in the TOML loader (`retired_key_error`, `src/config/mod.rs`): `[global.telemetry.looking_glass]` and `[[policy.import]]`/`[[policy.export]]`, both removed in v0.51.0. | Actionable migration error instead of a bare serde unknown-field diagnostic. | Two string branches; trivial. | removed (v0.63) | The pointers aged past the three-minor lifetime and were deleted; the documented `retired_key_error` insertion seam remains for C1. The retired keys now receive the ordinary typed-config diagnostic. |
| C3 | `BgpRoleConfig` serde aliases `rs` / `rs-client` (`src/config/schema.rs`). | Common shorthand spellings for RFC 9234 roles in operator configs. | Two attribute lines; zero runtime cost. | keep | Documented spellings, not a migration shim. |

**C1 status (2026-12-06):** the `enforcement = "legacy"` migration pointer
and the `rbgp doctor` legacy arm were deleted, long past the three-minor
pointer lifetime. The retired value now gets the ordinary unknown-variant
error. The `retired_key_error` seam remains for the other retired-key
pointers.

#### CLI surface

| # | Item | What it preserves | Cost of keeping | Classification | Removal mechanics |
|---|------|-------------------|-----------------|----------------|-------------------|
| L1 | Hidden `--from-file` compatibility aliases on `config diff` / `config plan` / `config apply` (`crates/cli/src/main.rs`), kept when file arguments became positional. The conventions comment pledged they "must never be removed" in the same file. | Old scripts invoking the pre-positional flag spelling. | Three hidden args + `candidate_file()` merge helper; near zero. The real debt was the "never" pledge, which contradicted the alpha posture. | removed (v0.65) | The three hidden args and helper were deleted, first-party callers and checked-in shell completions were migrated, and the CHANGELOG names the positional `CANDIDATE` spelling. The unrelated JSON CRUD `--from-file` flags remain. |
| L2 | Visible aliases `--peer` (for `--neighbor`) and `--asn` (for `--remote-asn`) throughout `crates/cli/src/main.rs`. | Both product-language spellings, by design (CLI conventions block). | Zero; clap renders them in help. | keep | Canonical convention, not a shim. |
| L3 | `rbgp rib diff` older-daemon fallbacks from #1367: single-peer tolerance for daemons that omitted `page_version` and bare-MED fallback/caveat machinery. | Version-less legacy path for ≤v0.62 daemons. | A fallback state machine and caveat surface. | removed (v0.65) | Every live page must carry one unchanged `page_version`; missing values return daemon-upgrade guidance. `med_attr` alone is authoritative, so absent and explicit zero remain distinct. BIRD, GoBGP, and MRT producers preserve explicit MED 0; FRR omission remains documented because its source conflates zero with absence. |
| L4 | CLI rolling-upgrade fallback for an absent additive field: the `neighbor_source_label` "range unavailable" arm (`crates/cli/src/output.rs`). | `rbgp` from HEAD reading a previous-minor daemon that predates `accepted_dynamic_range`. | One small, individually tested branch. | keep (policy-bounded) | The max-prefix action absence derivation was removed for v0.65; HEAD now trusts the authoritative `NeighborState.max_prefix_action`. The remaining range-unavailable branch is governed by the N-1 rule and is prunable once its emitting release is two minors old; no new per-branch decision is needed. |

#### API surface (protobuf / metrics)

| # | Item | What it preserves | Cost of keeping | Classification | Removal mechanics |
|---|------|-------------------|-----------------|----------------|-------------------|
| A1 | `AddNeighborRequest.config` legacy carrier — field 1 outside the oneof-shaped pair, kept by ADR-0118 when `NeighborCreateIntent` became the presence-aware create path. | Clients and embedders that still populated the bare field through v0.64. | Dual-carrier validation on every create. | removed (v0.65) | Field 1/name `config` are reserved. Field-2 `intent`, inner config, and mask are required before mutation; v0.64 intent wire bytes remain accepted. The pinned NeighborService message graph was re-blessed without a signature change. |
| A2 | `PathsLimitState.effective_send_max` raw cap (`proto/rustbgpd.proto`), superseded by the presence-aware `effective_send_limit`. | New clients reading pre-`effective_send_limit` daemons; old clients reading the raw field. | One conflated field (0 vs UINT32_MAX sentinel encoding) plus the client-side fallback read. | removed (v0.65) | Paths-Limit is Experimental and outside v1 (`docs/v1-stable-contract.md` role matrix). Field number/name 5 are reserved, the CLI fallback and JSON raw key are gone, and field 6 alone carries inactive (absent), unlimited (zero), or finite states. |
| A3 | `RouteEvent.event_id` process-local route cursor (`proto/rustbgpd.proto`, `crates/rib/src/manager/mod.rs`). It is the sole cursor on bare `ListRouteEvents` and remains nested in non-durable `WatchEvents`, which leaves `BgpEvent.event_id` unset on the wire. `rbgp events watch --backfill` uses it to deduplicate the history/live boundary. Only durable `SubscribeFromEvent` makes the envelope id authoritative and mirrors that durable id into the nested route payload as a convenience/back-compat copy (`crates/api/src/event_service/cursor.rs`). | Direct route consumers, non-durable unified consumers, and the CLI's process-local backfill handoff. | Two intentionally distinct cursor domains need clear documentation; durable route envelopes carry the id twice. | keep | This is live API state, not a compatibility shim. Preserve the direct process-local cursor and the durable mirror. Any future unification must first replace the bare route surfaces and the CLI backfill contract. |
| A4 | Legacy `bgp_otc_routes_blocked_total{peer,reason}` counter and `otc_routes_blocked` scalar, named "the compatibility surfaces" alongside `OtcRouteBlockedEvent` (`proto/rustbgpd.proto`). | Existing dashboards/alerts on the counter. | One counter family; metrics are the intended observation surface. | keep | Events complement, not replace, the counter; renaming metrics has its own cost (cf. the `bgp_aspa_records` rename cycle in v0.51.0). |

#### Recorded decisions and slipped removals

| # | Item | Recorded decision | Next step |
|---|------|-------------------|-----------|
| D1 | Legacy v1 config-history rows, the mixed-format reader, and the frozen v1 commit-confirm recovery reader. | **Removed (v0.65).** V2 JSON history remains active; legacy TOML files are ignored and retained. Proto enum value 2 and CLI rendering remain receive-only for N-1. | A locator-free retired journal refuses boot untouched. Recover with rustbgpd v0.64.0, or delete only after proving the old transaction terminal and current config intended. |
| D3 | Frozen v2 commit-confirm recovery reader (`src/confirm_journal/v2.rs`). | **Removed (v0.65).** V3 is the sole write/read authority. | A canonical v2 locator refuses untouched. Coexistence with locator-free retired authority is rejected before candidate or v3 mutation. |
| D2 | Unary `PlanConfigTransaction` / `ApplyConfigTransaction` (`proto/rustbgpd.proto`) alongside streaming Plan/Apply. | **Keep.** Unary Plan/Apply is the permanent, documented small-candidate path. Streaming remains additive and outside the initial v1 frozen inventory; it does not turn unary into a deprecation shim. | Preserve unary byte and behavior compatibility and the CLI's bounded `UNIMPLEMENTED`-only fallback. Any future reversal is a new blessed-surface decision subject to the v1 deprecation floor. |

**D1 status (2026-12-06):** the receive-only window is over. Proto enum value
2 and its name `CONFIG_HISTORY_PROVENANCE_STATUS_LEGACY_TOML_ONLY` are
reserved, and the CLI renders a value 2 from an old server as `unknown`.

#### Internal / examples (remove-now follow-up)

| # | Item | What it preserves | Cost of keeping | Classification | Removal mechanics |
|---|------|-------------------|-----------------|----------------|-------------------|
| E1 | Explicit UDS authorization ceremony in nine example configs carrying `[global.telemetry.grpc_uds]` + `principal` + `[security.grpc]` + `[security.grpc.roles]`; Docker Compose instead carries authenticated TCP. | The route-collector's declared `looking-glass = "observer"` mapping is a real least-privilege boundary. The other eight owner-only sockets gained no per-client discrimination from a listener-wide operator principal. | Eight examples taught ~12 lines of unnecessary ceremony as if required; this contradicted the implicit path shipped in #1429. | simplified (v0.63) | Eight ordinary examples now use the implicit owner-only UDS; this changes only their audit label (`operator` / `authn=uds` → `local-operator` / `authn=uds_owner`), not socket access or authority. Route-collector retains the observer UDS and Docker retains authenticated TCP. `config_examples_parse` freezes those two deliberate explicit boundaries. |

## Consequences

- One place answers "why does this still exist and when does it die" for
  every known shim; new compat retentions should add a row here in the same
  PR that introduces them.
- The three-minor / N-1 lifetime policies convert future removals from
  per-item debates into scheduled cleanups.
- The former open calls are closed: unary Plan/Apply remains permanent; L1,
  A2, D1, and D3 were removed for v0.65.
- C1 and A1 completed their blessed-surface re-bless and CHANGELOG migration;
  retained entries continue under their recorded compatibility policy.

## Status addendum (2026-12-06): pre-v1 CLI spelling removals

Before v1, the project removes dead CLI spellings outright instead of keeping
them through a deprecation window. Each removal ships with a changelog entry,
an upgrade note mapping the old spelling to the new one, and a usage error
(exit 64) whose tip names the replacement. The table rows above are the dated
record and stay as written; this addendum records the later outcome.

| Item | Outcome | Replacement |
|------|---------|-------------|
| L2 visible aliases `--peer`, `--asn`, and `--peer-asn` on `diff snapshot from-mrt` | **Reversed and removed.** The "keep: canonical convention" decision and the rule that every peer selector adds a visible `--peer` alias no longer hold. | `--neighbor`, `--remote-asn`, `--neighbor-asn` |
| L4 `neighbor_source_label` "range unavailable" arm, with the other older-daemon fallbacks whose emitting release is two or more minors old: the BFD "predates field 5" text, the unicast and FlowSpec "did not report an outcome" delete text, `doctor`'s no-negotiated-family inbound-bound branch, and the TUI "not exposed by older daemon" wording | **Removed** under the N-1 rule. A current daemon always sets each field. An absent optional field renders neutrally, and the doctor check bounds exactly the negotiated families. | plain `dynamic`, `remote AdminDown cause unknown`, `deleted`, `not configured`, `not flagged` |
| Hidden `--address` alias on `events` and its `watch`, `sessions`, `policy`, and `evpn` views (renamed in v0.73; no earlier row) | **Removed.** | `--neighbor` |
| Hidden `--page-size` alias on `rib fib`, the EVPN peer views, and the family page arguments (renamed in v0.73; no earlier row) | **Removed.** | `--limit` |
| `neighbor <addr> softreset` subcommand alias (v0.79; no earlier row) | **Removed.** The word stays reserved, so `rbgp neighbor softreset` is a usage error, not an interface lookup. | `refresh-in` |
| Visible `--nexthop` alias on `rib add` (v0.69; no earlier row) | **Removed.** | `--next-hop` |
| Second case spelling of multi-word enum values: the v0.73 rule that the snake_case value also accepts kebab-case (and older kebab-case values accept snake_case), the hidden `--rpki-state not-found`, and the hidden case aliases on `rpki verify-path --role` (no earlier row) | **Reversed and removed.** Each value accepts one spelling, the one output, JSON, the proto, and the config echo back: snake_case, except `diff snapshot from-mrt --view`, which stays kebab-case. Short names that are not case variants (`ipv4`, `labeled-v4`, `rs`, `rs-client`) stay. | The echoed spelling, such as `not_found`, `ipv4_unicast`, `best_changed`, or `adj-rib-out-capture` |
| A3 durable `SubscribeFromEvent` mirror of the envelope id into the nested route payload | **Gone with the durable event history (v0.79).** `BgpEvent` fields 21 (`event_id`) and 22 (`otc_route_blocked`) are reserved. `RouteEvent.event_id` remains the one process-local route cursor, kept as live API state. | None; the process-local cursor stays |
| A4 `bgp_otc_routes_blocked_total{peer,reason}` and `otc_routes_blocked`, described as compatibility copies of `OtcRouteBlockedEvent` | **Keep, reworded.** The structured event left with the durable event history (v0.79), so the counter and scalar are the OTC observation surface, not a copy of anything. | None |
| C3 `BgpRoleConfig` input aliases `rs` / `rs-client` | **Confirmed keep.** They are the RFC 9234 role names (`RS`, `RS-Client`; ADR-0071), also used by other BGP implementations, not compatibility spellings. Output and saved configs use `route_server` / `route_server_client`. | None |

`REMOVED_SPELLINGS` in `crates/cli/src/main.rs` lists every removed spelling
with its replacement. It drives the usage-error tip, and the CLI vocabulary
test fails if any removed spelling comes back as a flag, alias, or subcommand
name. For enum values, `reject_case_variant` makes a spelling that differs
from an accepted one only in `-` vs `_` a usage error naming the accepted
spelling, and `enum_values_have_one_spelling` fails if a flag's values or
aliases hold such a pair again.
