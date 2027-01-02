# Grafana Dashboard

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

A ready-to-import overview dashboard lives at
[`grafana/rustbgpd-overview.json`](../grafana/rustbgpd-overview.json)
(uid `rustbgpd-overview`). It covers session health (including graceful
restart and slow-peer queues), RIB scale, update-group membership,
policy-transition actor occupancy, accepted-policy age, policy decisions and
engine errors, route-safety rejections and selection-deferral state,
BMP and event-stream health, RPKI/ASPA state, core operations, and each
daemon's build version. Every panel references metrics the daemon actually
exports from `crates/telemetry/src/metrics.rs` — no speculative series.

An explicitly **Alpha** EVPN operations dashboard lives at
[`grafana/rustbgpd-evpn.json`](../grafana/rustbgpd-evpn.json)
(uid `rustbgpd-evpn-alpha`). It covers the currently exported Type-2 local
origination signals, aggregate Type-3-inclusive Loc-RIB state, Type-5/IP-VRF
state, DF and attachment-circuit state, duplicate-MAC quarantine, dataplane
repair/adoption/reap activity, ownership conflicts, decomposed-runtime
fail-stops, and the core-isolation hold state and signals. Alpha means its panels and variable contract may change with the
VTEP surface.

## Enable the metrics endpoint

Metrics are served by the daemon's built-in Prometheus listener,
configured in [`[global.telemetry]`](../reference/configuration.md#globaltelemetry):

```toml
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
```

The same listener serves `/metrics`, `/livez`, and `/readyz`. Omit
`prometheus_addr` to disable it.

On Linux, each private registry also registers the standard process collector.
Readable, usable `/proc` process data is required: inaccessible data can omit
`process_start_time_seconds`, while unusable boot or stat data can leave its
value zero, preventing the alert from establishing a restart. The shipped
`RustbgpdRestarted` rule reports a sampled start-time change for the stable
`job="rustbgpd"` target over ten minutes. It is a generic restart signal:
planned, manual, and package-driven restarts fire too. Missing pre- or
post-restart samples or changing target labels can miss a restart, and the
signal expires after ten minutes. It cannot attribute exit 70, a crash, or any
other reason; logs and the service manager remain authoritative.

## Prometheus scrape config

Copy `examples/prometheus/rustbgpd-alerts.yml` next to `prometheus.yml`
(`share/monitoring/` in the release tarball). Use a 15s scrape interval and
a 30s evaluation interval to match the rule tests. Merge the global setting
with your existing configuration; it affects other rule groups too.

```yaml
global:
  evaluation_interval: 30s

rule_files:
  - rustbgpd-alerts.yml

scrape_configs:
  - job_name: rustbgpd
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9179"]
```

Loopback works only when Prometheus and rustbgpd share a network namespace.
For separate containers, bind `prometheus_addr` to the daemon's private
address and put that address and port in `targets`. Keep the listener off
public networks. In Grafana, add a Prometheus data source using the URL
Grafana can reach (port 9090 by default). Set its scrape interval to 15s
to match the job, so `$__rate_interval` covers enough samples.

Check `up{job="rustbgpd"}` in Prometheus. Expect one `1` per daemon.
Keep a distinct, stable `instance` label per daemon (by default, the target
address and port). Reusing a label can merge peers or break identity joins.
If you rename the job, update `RustbgpdDown`, `RustbgpdRestarted` and
`MrtDumpStale` in the rule file. Check **Alerts** after reloading Prometheus.

The `/metrics` exposition exceeds 200 KiB even with a single peer. In
HTTP-scraping collectors with a 64 KiB text-history cap (such as Zabbix
Prometheus preprocessing), disable history storage on the raw master item so
only the extracted dependent metrics are stored. When forwarding
`log_format = "json"` output from systemd journald or a log file into Loki,
parse `level`, `target`, and `fields.message` from JSON lines; the short
startup banner is plain text without a `level` field.

## Import the dashboard

1. Grafana → **Dashboards → New → Import**.
2. Upload `docs/grafana/rustbgpd-overview.json` or the Alpha
   `docs/grafana/rustbgpd-evpn.json` (or paste its contents).
3. Select your Prometheus source in **Data source** on the dashboard.
   You can change it there even if Grafana shows no import prompt.

Template variables:

- **Instance** — Prometheus `instance` label, populated from
  `bgp_rib_outbound_registered_peers` (always exported, even at zero).
  Choose **All** to compare daemons. Totals and the top ten policies
  appear per instance, including when two daemons share a peer.
- **Peer** (`$peer`) — the `peer` label, populated from
  `bgp_peer_admin_enabled`, so configured peers appear even before their first
  FSM transition. A never-bound interface-only neighbor has no
  `bgp_peer_admin_enabled` series until discovery binds an address; it appears
  in `bgp_peer_info` and the RFC 8212 gauges, not in `$peer`. Per-peer metric
  families use the same identity: a bare
  neighbor address (`192.0.2.1`, `2001:db8::1`), a scoped address for a static
  IPv6 link-local neighbor (`fe80::1%eth0`), or a stable `interface:<name>`
  label for an interface-only neighbor. Its learned address is separate
  `bgp_unnumbered_peer_address_info` metadata. One selector drives every
  per-peer panel. Group by `(instance, peer)` to keep the same neighbor
  on different daemons separate. Supports multiple
  values and All. The selector value stays that neighbor's label; the member's ASN,
  description, and peer group live on the
  `bgp_peer_info{peer,interface,remote_asn,description,peer_group}` identity
  metric, and the **Peer identity** row joins it onto session truth with
  `* on (instance, peer, interface) group_left(remote_asn, description)` so a
  legend can read `Example Member AS64496 192.0.2.1` instead of the address
  alone. Copy that join onto any other per-peer panel that needs a name.

Per-peer series are reaped when a peer is deleted, so stale values age out after
the next scrape.

The EVPN dashboard intentionally offers only **Instance** and configured
**VRF** selectors. Both support multiple values and All through simple regex
matching. It does not expose MAC, ESI, netdevice name, peer, or IP selectors;
panels aggregate those dimensions away from rendered output and navigation.
At most 256 MACs per daemon have their own `mac` label in the
`evpn_duplicate_mac_*` series; other MACs share the `mac="_other"` value, and a
MAC with neither a recent move nor an active quarantine loses its own series to
a new MAC when all 256 values are in use. Deleting or redefining a VNI removes
its series. Prometheus keeps each label value it has scraped until retention,
so storage and query scans can still grow over time even though the displayed
result is aggregated.

## Alert rules

For paging, start with `severity: critical` in the shipped rules. For example,
`RustbgpdDown` means Prometheus has missed scrapes for two minutes. Check the
daemon and the scrape path. Route `severity: warning` to a review queue, but
escalate if service is affected or a limit could trip before the next review.
`BgpMaxPrefixNearLimit`, for example, warns at 80% usage for ten minutes.
Set the notification routes in your alert manager, not in rustbgpd.

A ready-to-load Prometheus alert-rule pack (rules include daemon down and
restarted, slow runtime-config settlement, session down/flapping,
delayed outbound registration, empty Adj-RIB-In, max-prefix near-limit, breach, shutdown latch and sustained
inbound blocking, empty RPKI VRP table, update-group residue growth, update-group recovery fallback
under a resource limit, stalled outbound resync, stalled policy transition, a
slow peer, RFC 8212 missing import/export policy, sustained outbound-prefix blocking,
rejected and authoritative partial SIGHUP reloads and failed retained reload tasks,
dynamic-neighbor admission near-limit and rejection,
actor polls above 200ms, exact-export rejection, malformed UPDATE disposition,
selection-deferral timeout and ledger overflow, outbound writer deferral,
refused outbound commits, RFC 9687
send-hold teardown, session event source loss, live event-stream
lag/desynchronization, BMP feed loss and stream divergence, BMP
control-event and Loc-RIB source drops, policy evaluation errors, BLACKHOLE
discard install activity and admission limits, repeated general FIB planning failures, RPKI cache RTR session loss,
large record losses, disagreement between caches, End-of-Data readiness
and retained-data near-expiry, stale MRT dumps, skipped
systemd watchdog pings, a stalled RIB readiness verdict, inbound connections
dropped by NOTIFICATION backoff, a degraded next-hop tracking kernel read,
EVPN core-isolation hold and fault states, and
an `esi = "auto-lacp"` Ethernet Segment that stays not ready)
ships at
[`examples/prometheus/rustbgpd-alerts.yml`](../../examples/prometheus/rustbgpd-alerts.yml),
with per-rule unit tests in
[`rustbgpd-alerts_test.yml`](../../examples/prometheus/rustbgpd-alerts_test.yml)
(`promtool test rules`). It assumes the scrape config above
(`job_name: rustbgpd`).

The pack ships these alert names:

- **Daemon, runtime config, and readiness:** `RustbgpdDown`,
  `RustbgpdRestarted`, `BgpRuntimeConfigSettlementSlow`,
  `BgpRuntimeConfigSettlementHalfBudget`, `BgpSighupReloadRejected`,
  `BgpSighupReloadKnownPartial`, `BgpSighupReloadTaskFailed`,
  `BgpManagementServerCrashed`, `BgpReadinessRibStalled`,
  `BgpSystemdWatchdogPingsSkipped`, `BgpFibPlanningStalled`,
  `BgpFibKernelFailures`, `BgpFibRoutesRejected`.
- **Automation:** `BgpLogLinesDropped`, `BgpGrpcServerCertificateExpiring`,
  `BgpGrpcRepeatedFailures`, `BgpConfigRollback` and, with the target labels
  below, `BgpInjectionLeaseExpired` and `BgpFlowSpecExportShortfall`.
- **Sessions and peers:** `BgpSessionNotEstablished`, `BgpSessionFlapping`,
  `BgpPeerSlow`, `BgpPeerOutboundUnregistered`, `BgpPeerAdjRibInEmpty`,
  `BgpMaxPrefixLimitExceeded`, `BgpMaxPrefixLatched`, `BgpMaxPrefixBlocking`,
  `BgpMaxPrefixNearLimit`, `BgpMaxPrefixLimitTooHigh`, `BgpSessionCrashLatched`,
  `BgpInboundNotificationBackoffDrops`, `BgpDynamicNeighborSlotsNearLimit`,
  `BgpDynamicNeighborLimitRejected`, `BgpRfc8212MissingImportPolicy`,
  `BgpRfc8212MissingExportPolicy`, `BgpOutboundPrefixBlocking`,
  `BgpSendHoldExpired`.
- **Update groups, policy, and selection:** `BgpUpdateGroupResidueGrowing`,
  `BgpUpdateGroupRecoveryLimited`, `BgpOutboundResyncStalled`,
  `BgpPolicyTransitionStalled`,
  `BgpPolicyTransitionActorPollExceededReadinessBudget`,
  `BgpPolicyTransitionFallback`, `BgpSelectionDeferralTimedOut`,
  `BgpSelectionDeferralLedgerOverflow`, `BgpNextHopTrackingDegraded`,
  `BgpPolicyEvalErrors`, `BgpExactExportRejected`, `BgpMalformedUpdate`.
- **Outbound and streams:** `BgpOutboundRouteDrops`,
  `BgpOutboundCommitRefused`, `BgpSessionEventSourceDrops`,
  `BgpEventStreamLagged`, `BmpSourceDrops`, `BmpStreamDiverged`,
  `BmpControlEventDrops`, `BmpLocRibSourceDrops`, `BmpCollectorDrops`.
- **Dataplane, RPKI, MRT, and EVPN:** `BgpBlackholeDiscardInstallActivity`,
  `BgpBlackholeDiscardAdmissionLimited`, `RpkiVrpTableEmpty`,
  `RpkiCacheEndOfDataNotReady`, `RpkiCacheDisconnected`,
  `RpkiCacheRecordDrop`, `RpkiCacheRecordDisagreement`,
  `RpkiCacheDataNearExpiry`, `RpkiTaskRestarted`, `RpkiCacheResyncPending`,
  `MrtDumpStale`, `EvpnAutoLacpSegmentNotReady`, `EvpnCoreIsolationHold`,
  `EvpnCoreIsolationFault`.

For a dedicated mitigation controller, set only the labels that describe
**every** peer or owner on that target. For example, replace its entry under
`static_configs` with:

```yaml
      - targets: ["192.0.2.10:9179"]
        labels:
          send_only: "true"
          continuous_leases: "true"
          flowspec_full_export: "true"
```

- `send_only` suppresses `BgpPeerAdjRibInEmpty` when you expect no incoming
  routes. On mixed targets, silence the alert for specific peers instead.
- `continuous_leases` warns on any owner expiry, even with no keys left.
  Leave it off if you let leases lapse to clean up temporary rules.
- `flowspec_full_export` warns after two minutes when an Established peer
  has fewer advertised than selected IPv4 or IPv6 FlowSpec rules. Use it
  only if every edge should receive the whole table for each active family.
  Leave it off for selective exports. Equal counts cannot prove the same
  rules reached the router or that it enforces them.

See [automation alerts](../reference/operations.md#automation-alerts) for
the trigger windows, expected alerts during maintenance and checks to run.

`BgpPeerOutboundUnregistered` warns when an Established peer has no
update-group series for five continuous minutes. Values `0` and `-1` both mean
registered. The hold is an investigation policy: queued imports can defer
some registrations without a fixed maximum, and the warning is not proof of lost
registration. Matching preserves `instance` and `peer`; neighbors with
the same link-local address on different interfaces have separate `peer` values.
See [delayed outbound registration](../reference/operations.md#delayed-outbound-registration)
for the distinct snapshot-and-session-age advisory in `rbgp doctor`, which
requires a known supporting daemon version before reporting absence.
The daemon's own `bgp_rib_outbound_registration_pending_oldest_seconds`
measures the oldest registration wait directly, without the join; it is an
investigation signal with the same no-fixed-bound caveat.

`BgpSessionNotEstablished` joins `bgp_peer_info` with
`group_left(remote_asn, description, peer_group)`, so its alert labels carry
the member identity for routing and notification templates. A peer with no
identity row still fires through an `or ignoring(...)` fallback without those
labels; the join can add labels but never suppress the alert.
`BgpMaxPrefixLatched` uses the same join for a peer held off by a max-prefix
shutdown latch, which `BgpSessionNotEstablished` deliberately skips;
`BgpSessionCrashLatched` does the same for the session-task crash latch.

`BgpNextHopTrackingDegraded` fires when `bgp_next_hop_tracking_degraded` reads
1 for a minute. The metric exists only when [next-hop
tracking](../reference/configuration.md#next-hop-tracking) is enabled.
Selection falls back to ordinary ranking, so a known-down exit can keep traffic
until the reader recovers. Check the daemon log and whether the daemon can read
the Linux main routing table. Run `rbgp nexthop ADDR` for the exit named by
`rbgp rib --prefix PREFIX --explain`. After the last complete answer expires,
the tracker reports `unknown`, not a confirmed recovery.

The loss alerts use a 10-minute counter-increase window and clear after
the last increment ages out:

- `BgpOutboundRouteDrops` is warning severity because the daemon recovers
  automatically. The peer writer channel was full or closed, or the peer had
  no registered writer, so outbound work of some address family did not reach
  the writer. Ordinary updates and initial dumps enter dirty-peer resync; a
  peer-refresh response stays owed and is sent once the channel has room; and
  prefix-limit recovery stays queued for automatic family-scoped retry. A
  closed channel belongs to a session that is going down, and its next session
  receives a full initial advertisement. No manual refresh is needed. Look for
  a slow receiver with `bgp_peer_slow` and `bgp_peer_outbound_queue_depth`.
  Temporary collision-failback ROUTE-REFRESH saturation is retained and
  retried, so it does not increment this counter.
- `BgpOutboundCommitRefused` is warning severity and fires only for
  `reason="missing_encoder"`: the peer registered without an exact export
  encoder, so route-bearing updates fail closed until a new session registers.
  `selection_gate` refusals are expected while RFC 4724 selection is deferred,
  `evpn_recovery` refusals are bounded EVPN recovery decisions, and
  `outbound_credit` refusals mean the queued updates hold the peer's whole
  outbound row credit or a whole-table update is in flight; they resync when
  the condition clears.
- `BgpSendHoldExpired` is critical because an RFC 9687 expiry on the current
  connection closes it locally without a NOTIFICATION after the remote
  endpoint stopped draining TCP. A late report from an older connection can
  arrive after the session ended for another reason; check
  `bgp_session_down_total` for the actual cause. Repeated increments indicate
  a persistent problem with the receiver or path. Inspect the writer and peer.
- `BgpEventStreamLagged` is warning severity because the daemon and routing
  sessions remain live, but the named `service`/`source` lost incremental
  events. Reopen the watch first. For [WatchEvents](../reference/api.md#watch-unified-events),
  wait for response headers, buffer events while taking a fresh snapshot,
  then reconcile. Repeat on another gap or disconnect.
  For `dataplane_route` and `bfd`, the daemon's own event bridge
  can lag too; then every live watch missed the events. The daemon log says
  `bridge lagged` or `subscriber lagged`.
- `BgpSessionEventSourceDrops` is warning severity because a session event was
  lost before peer-manager publication. The `kind` label distinguishes
  `state_change` from `notification`; `reason` distinguishes a full source
  channel from a closed receiver. For state-change loss, take a fresh neighbor
  snapshot. For notification loss, consult the structured daemon logs. The
  alert clears after the last source drop ages out of its 10-minute window; a
  flat historical counter stays quiet.
- `BmpSourceDrops`, `BmpLocRibSourceDrops`, and `BmpCollectorDrops` are warning
  severity because routing is unaffected. For `BmpSourceDrops`,
  `channel_full` and `channel_closed` mean a source-channel event or report was
  lost, while `state_query_timeout` and `no_stats_available` mean one periodic
  report was omitted and will be retried on the next tick. `encode_error` means
  a received route was too long to rebuild and is missing from a `rib_in_pre`
  table. `batch_over_limit` and `rib_in_post_channel_full` mean one post-policy
  route change was too large for the BMP queue or that queue was full; affected
  collectors reconnect for a fresh table. `rib_in_post_channel_closed` means the
  BMP manager has stopped, and restarting rustbgpd restores collection. An
  increment alone does not prove that the
  Route Monitoring stream diverged or reset; `bmp_stream_diverged` is the
  authoritative per-peer divergence signal. After a lost Loc-RIB update
  the daemon closes the connection of each `loc_rib` collector, connects
  again and sends a fresh dump. At shutdown, `channel_closed`
  can also count changes after the BMP manager has stopped. Check the
  fresh dump after reconnect. An `encode_error` can recur on every dump
  until the selected route changes. A collector-side drop affects only
  that collector. Inspect source
  pressure, session responsiveness, `bmp_collector_drops_total`, and the
  `bmp_loc_rib_dump_live_buffer_*` gauges.

These loss rules intentionally alert on the exported loss counters, not
adjacent queue-depth, subscriber-count, or slow-peer gauges. A flat non-zero
counter is historical evidence and does not keep them firing; only a new
increment inside the bounded window does.

## Reading notes

- **Daemon build versions** lists the running version for each selected
  instance. To find reachable daemons that still need an upgrade, replace
  `X.Y.Z` with the target version and `rustbgpd` with your scrape job:

  ```promql
  (up{job="rustbgpd"} == 1)
    unless on (job, instance) bgp_build_info{version="X.Y.Z"}
  ```

  This returns every successfully scraped instance that doesn't report the
  target version, including newer builds and releases that predate the
  metric. Check `rbgp health` for instances missing from the table.
- Counters usually use `rate(...[$__rate_interval])`; a few use `increase`
  with a fixed window. Gauges are plotted raw. Single-stats use last-not-null.
- **Peer administrative / session truth** plots
  `bgp_peer_admin_enabled{peer,interface}` and
  `bgp_peer_session_established{peer,interface}` as 0/1 steps. Its legends
  show both `peer` and `interface`; scoped link-local peers carry the scope in
  `peer` (for example `fe80::1%eth0`), and unscoped peers carry an empty
  `interface`. The shipped session-down alert joins these exact labels, so
  enabled peers that never reached Established are visible while disabled peers do not
  page. The admin series is the effective administrative state, so a peer held
  by a max-prefix latch, a session-crash latch, or a dampening capacity block
  also reads 0. `BgpMaxPrefixLatched` and `BgpSessionCrashLatched` cover the
  two latches; a capacity block has no shipped alert, so check peer status and
  logs and use an explicit `rbgp neighbor <addr> enable` to clear it.
- Query `bgp_peer_session_state` directly, keeping `interface` to distinguish
  scoped peers. Between transitions, the six rows sum to one per peer:
  `sum by (instance,peer,interface) (bgp_peer_session_state) == 1`.
  A scrape during a transition can mix old and new rows. Do not alert on
  a single mismatch.
  Recent Established losses can be grouped without log parsing via
  `sum by (instance,peer,interface,reason)
  (increase(bgp_session_down_total[$__rate_interval]))`. The fixed `reason`
  vocabulary separates locally initiated and remotely received NOTIFICATION
  teardown, local/remote close without NOTIFICATION, transport failure, and
  defensive `unknown`. Local initiation remains the cause when best-effort
  NOTIFICATION delivery fails; neither query adds an alert or overview-dashboard
  panel.
- **Peer identity** lists every selected `bgp_peer_info` row as an instant
  table, and **Session truth by member identity** repeats the Established
  state from the session-truth panel with the joined legend. A peer whose
  identity row is absent stays visible on the session-truth panel and is
  simply missing from the joined one. `description` falls back to the
  neighbor address when none is configured; free-text labels are scrubbed of
  control characters and bounded to 128 characters.
- **Adj-RIB-Out paths per peer** includes VPN paths. For a VPN-only peer,
  compare the VPN panel with `rbgp --json rib vpn advertised PEER`, not
  the unicast `prefixes_sent` count in `rbgp --json neighbor`.
- The graceful restart panel can show zero timer expirations before the
  first restart window. The active and stale gauges can be absent before the
  first restart window and stay at zero after the window closes. A rate needs
  at least two scrapes. For counters that first appear on an event, check the
  raw total as well: the first sample alone cannot show an increase.
- Exact-export rejection and malformed-UPDATE disposition rates share the
  `$peer` selector, like every other per-peer panel.
  Outbound route-drop and RFC 9687 send-hold alerts preserve that same `peer`
  identity. The live event-stream lag alert instead preserves the metric's
  native `service` and `source` labels so operators can restart the affected
  watch before taking a fresh snapshot.
  The selection-deferral state panel renders
  the raw `active` and `waiters` gauges as steps because their discrete changes
  are normal convergence activity. Only timeout and bounded-ledger-overflow
  counter increases alert; ordinary release reasons do not. Event-rate panels
  filter out zero-valued seeded series so the legend remains actionable on
  large peer fleets.
- rustbgpd materializes the bounded route-safety counter label sets when a
  session or selection-deferral family is created, before its producer actor
  runs. Prometheus still has to scrape that zero value to establish a sampled
  baseline, as with any pull-based counter.
- Max-prefix capacity panels show one series per peer, `family` and `stage`.
  `family` is `aggregate`, `ipv4_unicast`, `ipv6_unicast`,
  `l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `ipv4_labeled_unicast`,
  `ipv6_labeled_unicast`, `l2vpn_evpn`, `ipv4_flowspec`, `ipv6_flowspec`,
  `rtc`, `linkstate` or `linkstate_vpn`. `stage` is `accepted`, plus
  `received` for the two unicast families. Limit/headroom series
  are intentionally absent for unlimited scopes, and every capacity series is
  absent while the session is down; no-data is therefore distinct from zero
  headroom.
- **RFC 8212 missing policy** plots both raw directional gauges as 0/1 steps.
  Both zero-valued series exist for every configured peer even when enforcement
  is off, and are reaped only when the peer is removed.
- **Outbound prefix capacity** keeps raw peer/family usage, finite limit,
  headroom, and blocking state together. Only query D (`blocking`) uses the
  stepped 0..1 right axis; the cumulative `blocked_total` event counter is
  intentionally excluded.
- **Dynamic-neighbor admission capacity** plots raw used, limit, and saturating
  headroom gauges for each selected scrape instance. These daemon metrics are
  process-global and label-free; they cannot provide a listener- or range-level
  breakdown.
- **Dynamic-neighbor admission rejections** plots the non-zero admission
  rejection rate for each selected scrape instance.
- **Inbound connection drops by reason** plots the non-zero accept-path drop
  rate by `reason`. `notification_backoff` means a configured neighbor keeps
  dialing in during its escalated NOTIFICATION reconnect wait;
  `BgpInboundNotificationBackoffDrops` alerts on it.
- **Readiness probe failures** plots the non-zero rate of `/readyz` `503`
  responses by the failing component (`reason`). Successful but slow probes
  are not counted; they appear only as delayed-phase log warnings.
- Outbound queue depth is an absolute gauge of coalesced UPDATE frames, sampled
  at enqueue-batch and writer-drain boundaries. A short convergence spike is
  not itself a slow peer; `bgp_peer_slow` is the daemon's persistent 0/1 state.
- The update-group table is discrete. Group IDs 0 and above identify live
  groups and remain stable across content-equal reloads. Reinstalling a fully
  retired policy creates a new ID; `-1` means the peer is on the per-peer
  fallback path.
- **Policy transition in progress** is current state. **Last completed policy
  transition** is a retained terminal duration and does not count upward while
  another transition runs. Actor p99 uses a fixed 15-minute window and stays
  partitioned by `instance`, `job`, and `poll_kind`. Because polls exist only
  during transitions, p99 is sparse and legitimately shows no data/NaN outside
  those windows. The >200ms view is an `increase` estimate above the exact
  `le="0.2"` histogram boundary.
- **Policy transition outcomes** shows terminal committed, authoritative
  fallback-handoff, and cleanup-error rates by instance. It excludes work that
  never acquired transition ownership and non-terminal actor polls.
  `BgpPolicyTransitionFallback` alerts on either fallback outcome.
- **Config lifecycle outcomes** combines config-transaction activity with the
  bounded SIGHUP signal/task outcome rate. A recovery-fenced reload remains
  owned rather than terminal; use the `bgp_runtime_config_settlement_*` series
  for that state.
- **Accepted policy generation age** is informational and clamped at zero to tolerate clock
  correction. A static-policy deployment legitimately lets this age grow from
  boot; rejected reloads also leave the last accepted timestamp unchanged.
- "Peers registered for distribution" is
  `bgp_rib_outbound_registered_peers` — the closest exported gauge to
  the distribution-plane count. Current configured-peer health is the
  administrative/session truth panel above; state history remains available
  via `bgp_session_state_transitions_total`.
- Some gauges start at zero even with the feature off. Others, such as
  **BMP divergence repair**, have no series until the first event. The BMP
  drop and replay panels show only the series a configured collector,
  Loc-RIB source or event has produced; without a collector, the pre-seeded
  Loc-RIB source-drop counters stay at zero and the other BMP series are
  absent until their event occurs. Event-only series such as
  notifications, hold-timer events, active route-refresh windows,
  selection-deferral state, and config-transaction outcomes are absent until
  their event occurs. Check `rbgp metrics` for the underlying labels and
  allow at least two scrapes for a rate. With no IP-VRF configured, leave
  **VRF** on **All** to see any `_unscoped` projection drops.
- The "Memory (jemalloc)" panel is populated on every default build:
  `jemalloc` is the default allocator feature (release image, tarballs,
  and a plain `cargo build --release`). Only a stock-glibc
  `--no-default-features` build omits the `jemalloc_*` gauges, and the
  panel is then empty.
- EVPN metrics (the `evpn_*` families) remain off the overview dashboard; the
  dedicated Alpha dashboard aggregates MAC, ESI, and netdevice-name dimensions.
  There is no dedicated Type-3, VTEP-reachability, generic FDB/NHG installed
  total, or generic reconcile-report metric today. Type-3 is therefore visible
  only inside the aggregate EVPN Loc-RIB count; the dashboard does not infer
  unsupported per-route-type or installed-object totals.
- EVPN Alpha panels have series only when the matching local feature is
  configured or an event has been recorded: Type-2 local origination needs a
  bridge-bound L2VNI and local-MAC activity; IP-VRF panels need a configured
  `[[evpn_ip_vrfs]]` entry; DF, attachment-circuit gate, drain, and
  core-isolation segment panels need a bound `[[ethernet_segments]]` entry
  (core-isolation signals also need `[evpn_core_isolation]` enabled); managed
  netdev state needs `[managed_netdevs]`; duplicate-MAC panels appear after a
  move or quarantine. An empty panel means the feature is off or the event has
  not occurred, not a PromQL error.
- **Time since first recorded move for active quarantines** joins current
  quarantine state to the first move recorded for that series. Clearing and
  re-quarantining a MAC does not reset the timestamp. The daemon can reuse
  an idle label, and all MACs in `mac="_other"` share one timestamp per VNI.
  Do not read this panel as the age of the current quarantine.

## Validation and load-bearing proofs

Run the same checks as CI with:

```bash
python3 -m unittest -v scripts/test_check_grafana_dashboard.py
python3 scripts/check-grafana-dashboard.py
promtool check rules examples/prometheus/rustbgpd-alerts.yml
(cd examples/prometheus && promtool test rules rustbgpd-alerts_test.yml)
```

The dashboard checker validates both dashboards independently, parses JSON,
rejects non-integer and duplicate panel IDs, and links every target and
query-variable metric to a registered constructor in
`crates/telemetry/src/metrics.rs`. Histogram `_bucket`, `_count`, and `_sum`
series resolve only from registered histograms; aliases, empty discovery,
unregistered constructors, comments, free strings, and test literals fail
closed. It retains the canonical multi/All peer selector, load-bearing PromQL
and legends, panel types, discrete state rendering, RFC 8212 mappings,
outbound-blocking axis and exclusion, and dynamic-neighbor capacity/rejection
semantics. Descriptions, layout, row collapsed state, and particular unique IDs
are intentionally presentation choices rather than validation contracts.

For the EVPN Alpha dashboard, the checker additionally freezes every current
`evpn_*` family name, metric kind, and constructor label. Counter panels must
use `rate` or `increase` before aggregation; gauges must remain raw. It rejects
unknown selector labels, unsafe retention of MAC/ESI/name-style dimensions,
non-regex use of multi-value variables, metric typos, missing Alpha or operator
rows, and loss of any required source-backed signal.

The slow-peer fixture is red if its `== 1` predicate or five-minute hold is
changed. The RFC 8212 matrix covers import-only, export-only, and healthy peers;
the outbound-prefix matrix covers sustained, zero, and transient blocking.
The dynamic-neighbor admission fixture pins the exact 80% ratio and ten-minute
hold against a 79% control, a zero-limit control, and the pre-hold boundary.
Its rejection fixture separates an increasing counter from a flat non-zero
counter, then observes the event after it ages out to pin the ten-minute
`increase` window and single-event boundary.
The RFC 8212 import/export and outbound-prefix-blocking warnings are pending at
4m30s and firing at 5m30s, pinning their predicates and five-minute holds. The
actor fixture is red if `ignoring(le)` is removed, `le="0.2"` is moved to
`0.5`, `> 0` becomes `>= 0`, raw counters
replace `increase`, or `job`/`poll_kind` are aggregated away. Its firing
observation is in `(0.2, 0.5]`; exact-boundary and historical-flat controls
remain healthy.
Each route-safety counter fixture is red if its alert is deleted, its window is
shortened from 15 to 5 minutes, `increase` becomes a raw counter, or `> 0`
becomes `> 1`. Malformed UPDATE fixtures cover all three bounded RFC 7606
dispositions and go red when the rule is restricted to one; exact-export fires
four of the six canonical rejection reasons, and spans
unicast plus EVPN, so the demonstrated `reason="message_too_long"` and
`family="ipv4_unicast"` restrictions fail. Timeout and overflow fixtures each
fire across multiple supported AFI/SAFI values, so their demonstrated
single-family restrictions and timeout/overflow swaps fail independently.
Selection-deferral fixtures also inject normal active/waiter transitions and
an `all_eor` release so substituting any of those normal signals false-alerts
and fails.
