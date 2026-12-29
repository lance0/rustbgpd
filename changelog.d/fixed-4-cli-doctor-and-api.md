### Fixed

- `rbgp` reports a refused client certificate as
  `TLS error: … server rejected the client certificate`, not as a lost
  connection or `outcome unknown`. The exit code stays 1.
- `rbgp` and gNMI dial-out accept a certificate for `fe80::1` on a scoped
  address such as `[fe80::1%eth0]:50051`. gRPC and gNMI accept `Bearer` in any
  capitalization.
- `rbgp` over `https://` tries the other address family after 0.3 seconds if a
  host name has IPv4 and IPv6 addresses and the first does not answer. Before,
  one silent address used up the 5 seconds for the connection.
- `rbgp top` no longer cuts large numbers: AS 4200000010 appeared as `4200000`
  and 1,050,000 prefixes as `1,050,00`. A narrow terminal leaves out whole
  columns, and long help lines wrap. Neighbors sort by
  address value, and `TERM=dumb` turns color off.
- `rbgp rib advertised --explain` points to the other Add-Path paths of a prefix
  even when the send limit is one, unless an OTC-blocked best keeps the only
  slot. It omits the hint when a missing required export policy or the
  outbound prefix limit blocks all paths, even if another gate stops the
  best path first.
- After an abort or automatic revert that failed, the change is still open.
  `rbgp config` now offers the abort and confirm commands instead of a rollback
  that the daemon refuses.
- Fish completions offer the options of commands such as
  `rbgp policy chain set-import`. `rbgp neighbor --wide` stays aligned after
  Japanese and other double-width text.
- `rbgp evpn` and `events evpn` accept route types 1 to 6, and
  `rib bgpls --nlri-type` 1 to 65535. Other values, and `neighbor --wide` with
  an action, exit 64.
- `rbgp doctor` measures a connection outage from the first attempt, so a
  neighbor that never connected no longer looks fresh. It shows the gRPC status
  of a hidden error, not only `[REDACTED]`. If a local BGP probe fails although
  the daemon bound its listener, it points to the firewall and kernel limits,
  not to a bind permission.
- `rbgp doctor` no longer warns under `rpki.invalid_route_policy` and
  `aspa.invalid_route_policy` if the import policy rejects invalid routes after
  a loop, `prepend` or `remove`. Route servers that `rs-config-render` built
  from ARouteServer data showed this warning, although they rejected such
  routes. `GetValidationPolicyPosture` now answers `ENFORCED` for them.
- The `grpc_authz` log names in `request_summary` what every change acts on, for
  example `peer=192.0.2.10`, also if the call fails. It was empty for neighbor
  and policy changes. See the
  [log queries](../docs/reference/operations.md#grpc-audit-and-resource-guardrails).
- `rbgp diff advertised` no longer reports every route to an eBGP neighbor as
  changed when import policy sets `LOCAL_PREF`. It exits 2 for an iBGP neighbor
  with an LLGR-stale route, because it cannot know what was sent, unless you
  ignore both `local_pref` and `communities`. It now also calls `GetGlobal`,
  which needs the same access as `ListNeighbors`.
- `rbgp diff` commands refuse a `+` inside a hexadecimal value instead of
  comparing a damaged capture or snapshot under a changed value.
- `rbgp neighbor` reports the graceful-shutdown request of an interface-only
  neighbor without a learned address.
- `rbgp policy get` prints AS path length, LOCAL_PREF and MED bounds. VPN,
  labeled-unicast and EVPN explanations report `rfc8212_missing_export_policy`
  if the peer has no export policy.
- Explaining a route no longer adds to the hit counters of a conditional
  advertisement's `condition_policy`. With per-client best path,
  `ListPathExportDispositions` gives the reason that stopped the injected route,
  not another path.
- If an unnumbered neighbor changes its address or interface during a request,
  neighbor lists, policy counters, `ComparePolicy`, FlowSpec and export results
  no longer show its data under another neighbor.
- Many errors now say what to do next, for example `mixed transaction families`,
  common `.rpol` mistakes, and FlowSpec revision mismatches (the reason stays
  `REVISION_MISMATCH`).
- `rustbgpd-mcp`: `rbgp_list_rejected` returns 100 routes unless `limit` asks
  for up to 1,000, and counts the rest in `truncated_by_limit`.
  `rbgp_list_peers` reports `stale` instead of `idle` for a session that did not
  answer, and counts `routes_advertised` in all families. Errors say in
  `error.data.retryable` whether to repeat the call.
- If the system refuses a new thread during a scrape, only that `/metrics` or
  `GetMetrics` request fails (HTTP `500`, gRPC `INTERNAL`). Before, both could
  hang until a restart.
- `bgp_rib_dirty_resync_total` counts a paused initial replay as `still_dirty`,
  not `owing`.
