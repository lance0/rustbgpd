### Fixed

- `rbgp` reports `TLS error` (exit 1) for refused client certificates or
  missing HTTP/2. HTTPS retries across families after 300 ms of silence.
  `rbgp` and gNMI dial-out verify scoped IPv6 without the zone. gRPC and gNMI
  accept any case of `Bearer`.
- After a failed undo, history previews show daemon advice, not another
  rollback. A confirmation ID without state means unknown outcome: restart.
  Text `config status` sends pending commands to stderr.
- Fish completes nested options. `neighbor --wide` aligns double-width text
  and rejects actions. Withdrawals omit empty `from`. EVPN route types outside
  1–6 and BGP-LS `--nlri-type` outside 1–65535 exit 64.
- `rbgp diff advertised` skips eBGP LOCAL_PREF and needs `GetGlobal` (same
  access as `ListNeighbors`). `rbgp neighbor` shows `GShut Advertise Intent`
  for an interface-only neighbor before discovery. `policy get` shows AS
  path length, LOCAL_PREF and MED bounds.
- `GetValidationPolicyPosture` returns `ENFORCED` and doctor stops warning for
  invalid-route rejection after loops, `prepend` or `remove`. Best-path and
  export explanations keep Add-Path ranks, IDs and client traces consistent
  without inflating conditional hits. VPN, labeled and EVPN identify
  `rfc8212_missing_export_policy`.
- Unnumbered moves no longer mix up identities in neighbor lists, policy
  stats, `ComparePolicy`, FlowSpec or export queries. `rbgp` keeps
  `UNIMPLEMENTED` reasons and quotes names in hints.
- MCP infers import family and stops naming a fresh EVPN winner when none
  exists. gNMI `ONCE` counts against the stream limit until drained or closed,
  not until handle deletion.
- `RUST_LOG` accepts spaces around commas. Thread creation failure affects
  only that `/metrics` (500) or `GetMetrics` (`INTERNAL`) request.
  `bgp_rib_dirty_resync_total` counts paused replay as `still_dirty`;
  `bgp_rib_outbound_prefix_limit_actor_duration_seconds` includes partial
  recovery batches.
