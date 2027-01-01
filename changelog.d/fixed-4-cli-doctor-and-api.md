### Fixed

- `rbgp` reports `TLS error` for a rejected client certificate, handshake
  verification failure or missing HTTP/2 negotiation, not a lost connection
  or `outcome unknown` (exit 1). HTTPS tries the other address family after
  0.3 seconds if the first is silent.
- `rbgp` and gNMI dial-out accept a certificate for `fe80::1` at
  `[fe80::1%eth0]:50051`. gRPC and gNMI accept any capitalization of `Bearer`.
- `rbgp top` keeps large ASNs, counts, rates and flap totals intact. Narrow
  screens drop whole columns and wrap the footer. Scroll long help with
  arrows, `j`/`k` or Page Up/Down. Neighbors sort by address value.
  `TERM=dumb` disables color.
- After a failed abort or automatic revert, `rbgp config` history previews
  show the daemon's advice instead of offering another rollback.
  A confirmation ID without a state warns of
  an unknown outcome: restart the daemon. Text `config status` prints
  pending commands on stderr.
- Fish completes nested options. `rbgp neighbor --wide` aligns double-width
  text. Event withdrawals no longer end in an empty `from`.
- `rbgp evpn` and `events evpn` accept route types 1–6 and `rib bgpls
  --nlri-type` accepts 1–65535. Other values and `neighbor --wide` with an
  action exit 64.
- `rbgp doctor` times outages from the first attempt. Backward timestamps
  give an unknown duration. It shows paging errors and keeps the gRPC code
  when hiding a message. After a successful listener bind it suggests
  checking firewall and kernel limits, not bind permission.
  It probes scoped IPv6 listeners, recognizes port 0 and reports incomplete
  session history and RPKI record refusals since startup.
- `rpki.invalid_route_policy` and `aspa.invalid_route_policy` no longer warn
  for policies that reject invalid routes after a loop, `prepend` or `remove`.
  `GetValidationPolicyPosture` reports `ENFORCED` for them.
- `rbgp diff advertised` ignores LOCAL_PREF for eBGP. An LLGR-stale iBGP
  route causes exit 2 unless you ignore both `local_pref` and `communities`.
  The command also calls `GetGlobal`, with the same access as `ListNeighbors`.
  `rbgp diff` refuses `+` inside hex values.
- `rbgp neighbor` shows a drain on an interface-only peer before discovery.
  `rbgp policy get` prints AS path length, LOCAL_PREF and MED bounds.
- Export and best-path explanations use consistent policy data for Add-Path
  ranks, path IDs and per-client traces. They no longer inflate conditional
  policy hits. Export explain warns about mapped IPv4 next hops on IPv6
  routes and missing Extended Next Hop negotiation. VPN, labeled and EVPN
  explanations identify `rfc8212_missing_export_policy`.
- If an unnumbered peer moves during a query, neighbor lists, policy counters,
  `ComparePolicy`, FlowSpec and export results keep the correct identity.
- `rbgp` preserves `UNIMPLEMENTED` reasons and quotes names in command hints.
  Errors now explain mixed transactions, import replay waits, missing
  `retain_pre_policy`, common `.rpol` mistakes, conflicting FlowSpec actions
  and revision mismatches (`REVISION_MISMATCH`).
- MCP import explain infers family. Explanations add policy traces, cache
  evictions, ORR, ASPA and Add-Path details. `rbgp_test_policy` reports
  clamped limits and samples cut at 100. `error.data.retryable` is true
  for page changes and resyncs, false for TLS failures and shutdown.
- Thread creation failure now fails only that `/metrics` or `GetMetrics`
  request (HTTP `500`, gRPC `INTERNAL`) instead of hanging both.
- `bgp_rib_dirty_resync_total` counts paused initial replay as `still_dirty`,
  not `owing`. `bgp_rib_outbound_prefix_limit_actor_duration_seconds`
  includes recovery batches that stop at the next group for lack of room.
