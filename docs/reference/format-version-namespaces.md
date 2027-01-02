# Format and version namespaces

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

rustbgpd does not have one global "v1/v2/v3" format lineage. Each surface
below owns an independent namespace with its own compatibility rules. These
markers are independent of the product SemVer version and of one another;
a matching numeral does not imply a shared compatibility contract.

| Surface | Current marker | What the number means | Compatibility owner |
|---------|----------------|-----------------------|---------------------|
| Configuration epoch | Root `config_epoch = 1` or `2` ([`src/config/schema.rs`](../../src/config/schema.rs)); absence means `1` | Behavior gate for an omitted `global.ebgp_requires_policy`, not a TOML format version. | [ADR-0119](../adr/0119-rfc-8212-secure-default-config-epoch.md), [ADR-0125 DR4](../adr/0125-v1-stability-contract.md) |
| Protobuf package | `rustbgpd.v1` ([`proto/rustbgpd.proto`](../../proto/rustbgpd.proto)) | gRPC API package namespace; membership does not put every RPC in the frozen v1 inventory. | [Stability guide](stability.md), [ADR-0125](../adr/0125-v1-stability-contract.md) |
| Stable-surface inventory | v1 contract ([`v1-stable-surface.json`](v1-stable-surface.json)) | Exact compatibility boundary for the inventoried route-server, route-reflector, and scoped FlowSpec controller surfaces, with explicit exclusions. | [v1 stable contract](v1-stable-contract.md), [ADR-0125](../adr/0125-v1-stability-contract.md), [ADR-0139](../adr/0139-flowspec-controller-contract.md) |
| Commit-confirm authority | v3 (`VERSION = 3`, [`src/confirm_journal/v3.rs`](../../src/confirm_journal/v3.rs)) | Current durable pending-authority format. A retired journal (locator-free or v2) refuses boot with the artifact untouched instead of being decoded. | [ADR-0076 amendment](../adr/0076-config-transaction-model.md), [ADR-0122](../adr/0122-compatibility-debt-inventory.md) rows D1/D3 |
| Config history | [v2/v4 payloads](../../src/config_history/v2.rs), [v3/v5 metadata](../../src/config_history/v3.rs) | One newest-first twenty-row sequence. v4 and v5 add `principal` to v2 and v3 respectively. Only payload rows (normalized TOML up to 10 MiB) support rollback. Retired TOML is ignored and retained. Unknown versions (v6+ here, v4+ on v0.87) list as unreadable, keep their sequence and roster slot, and stop history recording until moved aside. | [ADR-0122](../adr/0122-compatibility-debt-inventory.md) row D1, [ADR-0124](../adr/0124-bounded-config-history-retention.md) |
| Runtime snapshot token | `kv1:` / `kv2:` prefix ([`src/config/mod.rs`](../../src/config/mod.rs)) | Keyed, process-local change-detector tokens minted by one algorithm. The prefix discriminates whether live runtime context is bound into the preimage — `kv1:` config only, `kv2:` config plus the global RIB's live update-group snapshot identity and any edit that is only in the accepted config file — not successive format generations. Production planning always binds context, so live tokens carry `kv2:`; callers compare tokens opaquely and re-plan after a daemon restart. | [ADR-0076](../adr/0076-config-transaction-model.md) |
| Streamed config frame | `FRAME_VERSION = 1` ([`crates/api/src/config_service/stream.rs`](../../crates/api/src/config_service/stream.rs)) | Exact version of the streamed Plan/Apply ingress frames. Independent of unary API versioning and outside the initial v1 frozen inventory (ADR-0125 DR6). | [ADR-0125](../adr/0125-v1-stability-contract.md) |
| CLI machine formats | `rbgp-json/2.1` (neighbor commands: nullable `prefixes_sent`; FlowSpec listings: no legacy `components`), `rbgp-json/1.9` (others), `rbgp-rib/1.3`, `rbgp-ribdiff/1`, `rbgp-ribsnap/1` (read only), `rbgp-ribsnap/2`, `rbgp-ribsnap/3` (VPN and EVPN sessions; outside the v1 inventory for now) | `rbgp-json` and `rbgp-rib` grow by additive minor versions; incompatible types, meaning, or removal need a major version. See the [CLI version history](../../crates/cli/README.md) for field names and omission rules, including the mutation, cache, policy and route explanations in `rbgp-json/1.9`. `rbgp-json/2.0` removes the legacy `components` array from FlowSpec listings while `--json-version 1` retains it. `rbgp-json/2.1` adds `prefixes_sent_by_family` and `rtc_memberships_received` to neighbor detail. `rbgp-rib/1.3` covers the optional `route.next_hop_unreachable` boolean; `rbgp-rib/1.2` covers the optional `route.lease` object; `rbgp-rib/1.1` added the `next_page_token` end-record field. `rbgp-ribdiff` may gain additive fields. The `rbgp-ribsnap` parser is closed and rejects unknown fields, so any schema change takes a new version; `rbgp-ribsnap/2` changed extended communities to strings, and the parser still accepts `rbgp-ribsnap/1`. | [v1 stable contract](v1-stable-contract.md#stable-surfaces) |
| Policy check report | `rbgp-policy-check/2.0` ([`crates/cli/README.md`](../../crates/cli/README.md#policy-check-as-a-ci-and-editor-gate)) | The `rbgp policy check -j` document. Consumers check `format` and the major version and ignore unknown fields; additive fields increment the minor version. A versioned format outside the v1 inventory for now. | [CLI reference](../../crates/cli/README.md#policy-check-as-a-ci-and-editor-gate) |
| Support bundle | manifest `format: 2` (`support-bundle-manifest/2`) | Frozen machine-readable doctor bundle layout with additive-fields-only evolution. Not a config-transaction format. | [v1-stable-surface.json](v1-stable-surface.json) |
| General FIB owned state | v5 (implicit 186), v6 (explicit protocol) ([`src/fib_runtime.rs`](../../src/fib_runtime.rs)) | `fib-owned.json` and `fib-owned-vrf-NAME.json` record the selected best next hop, the weighted next-hop set and link-local interface indexes. | [ADR-0066](../adr/0066-unicast-multipath-ecmp-fib.md), [ADR-0068](../adr/0068-weighted-multipath.md), [ADR-0069](../adr/0069-bgp-unnumbered.md), [ADR-0079](../adr/0079-kernel-state-crash-restart-reconciliation.md) |
| General FIB changes | v1 (`fib-owned.json.delta`, `fib-owned-vrf-NAME.json.delta`) | Updates to a specific full receipt. Version 0.90.4 ignores this file and cannot read a v6 full receipt. | [Kernel route records](configuration.md#kernel-route-records) |
| SRv6 VPN edge | `srv6-v1-*` and `srv6-encap-v1-*` | Separate ownership records for local SIDs and imports, valid only for the same boot and network namespace. | [SRv6 recovery](../how-to/srv6-vpn-edge.md#check-readiness-and-recovery) |
| GR restart marker | v3 current, accepts v1–v3 (`gr-restart.toml`, [`src/gr_restart_marker.rs`](../../src/gr_restart_marker.rs)) | Planned-restart marker: v1 carries the wall-clock expiry only, v2 binds the warm-checkpoint generation, v3 adds the restart clock domain (boot id, time namespace, boottime offsets and boottime expiry). The writer emits v3 and degrades to v2/v1 when clock sampling fails; the validator accepts each version only with its exact field set. | [ADR-0040](../adr/0040-gr-restarting-speaker.md), [ADR-0104](../adr/0104-shutdown-warm-checkpoint-publication.md) |
| Forwarding loss | v3, same format as the GR restart marker (`gr-loss-{ipv4,ipv6,evpn,vpn}.toml`, for a VRF `gr-loss-{ipv4,ipv6}-vrf-NAME.toml`, [`src/main.rs`](../../src/main.rs)) | Until when the forwarding bits of a family stay clear. Uses the fields and version fallback of the marker, never a checkpoint generation, and adds `duration_ms`, the whole time of the loss: the most that can be left after the wall clock was set back. An unreadable file counts as a loss and is replaced. Releases up to v0.90.4 ignore these files. | [RFC notes](rfc-notes.md#3--graceful-restart-capability) |
| BLACKHOLE ownership receipt | `schema = "rustbgpd.blackhole-owned/v1"` in `blackhole-owned.json` ([`src/blackhole/owned_state.rs`](../../src/blackhole/owned_state.rs)) | Exact-prefix authority for BLACKHOLE discard routes. The reader accepts only this schema string and rejects unknown fields; any load error leaves the file untouched and disables BLACKHOLE kernel mutations for the run. | [ADR-0060](../adr/0060-rfc-7999-blackhole.md), [ADR-0079](../adr/0079-kernel-state-crash-restart-reconciliation.md) |
| Warm checkpoint bundle | `format_version = 2` in `warm-bundle-v1/manifest.json` ([`crates/mrt/src/warm_bundle.rs`](../../crates/mrt/src/warm_bundle.rs)) | MRT encoding contract of the optional shutdown checkpoint. The reader requires the exact version. Startup never restores the bundle; with checkpointing enabled, a manifest of another version makes startup skip stale-entry cleanup with a warning, and shutdown publication stays available. | [ADR-0104](../adr/0104-shutdown-warm-checkpoint-publication.md), [ADR-0106](../adr/0106-warm-checkpoint-restore-decision.md) |

With `global.ebgp_requires_policy` omitted, epoch-less or epoch-1 configs
resolve to `false` (`legacy_omission`), while epoch 2 resolves to `true`
(`epoch_2_default`). Explicit booleans retain their value under both epochs,
and ADR-0125 DR4 keeps epoch-less and epoch-1 omission permissive forever.
The v1 inventory pins `Config.config_epoch` and `Global.ebgp_requires_policy`
as stable fields whose contextual default is that matrix; the epoch value is a
semantics selector, not a format version.

## On-disk reader support window

Keep a reader while any supported upgrade source can still leave that format
on disk. A release that writes only the new format can still leave an older
file untouched across restarts. Before v1.0, keep readers for files from
the previous two minor releases. This does not extend
[migration support](v1-stable-contract.md#compatibility-rules) beyond the
current and immediately previous minor. For v1.0, the supported source is the
last 0.x release. Within 1.x, keep every reader for the
[state files that the contract lists](v1-stable-contract.md#on-disk-runtime-state):
any older 1.x release can have written them.

## Why the compatibility behaviors differ

The namespaces deliberately do not share one policy:

- **Refuse retired authority** (commit-confirm journal): when interpreting an
  old format could corrupt recovery, boot refuses with the artifact untouched
  rather than guessing.
- **Refuse to write past a newer format** (config history): an older build
  lists a newer release's history row as unreadable and skips recording
  (with a warning) while it exists, so it never reuses that row's sequence or
  evicts it.
- **Known versions only** (FIB owned state). rustbgpd reads v5 and v6. It
  quarantines any other version and starts without ownership of the old
  routes. Only for a v1–v4 receipt, first start v0.87.0 with the existing FIB
  configuration and state directory and verify the rewrite to v5 before
  upgrading.
- **Opaque equality values** (runtime snapshot tokens): tokens are keyed and
  process-local; the only supported operation is passing one back verbatim
  for equality comparison. Never parse a token or depend on its prefix, and
  re-plan after a daemon restart.
- **Additive frozen format** (support bundle): the frozen public machine
  format evolves additively under the stable-surface inventory.
- **Exact version** (streamed config frame): ingress frames must carry exactly
  the current `FRAME_VERSION`; the frame is outside the initial v1 frozen
  inventory.
- **Refuse newer, leave intact** (BLACKHOLE receipt): a receipt this build
  cannot read stays on disk, unmigrated and unquarantined, and its contents
  are not rewritten. The daemon runs without the feature it backs.

Changing a reader floor, a token algorithm, the frozen bundle format, or the
streamed frame version is a separately reviewed behavior change owned by the
ADR or machine inventory linked above.
