### Changed

- **IPv4 and IPv6 unicast selection now ignores RPKI and ASPA state by
  default.** An Invalid route can beat a Valid route. Policy still sees both
  states. See the upgrade notes **before upgrading the first router** and
  [ADR-0149](../docs/adr/0149-opt-in-validation-ranking.md) for the reason.
  `ExplainBestPath`, `rbgp` JSON and MCP `rbgp_explain_best_path` report
  `rank_by_validation`. Older daemons omit it and always rank by validation.
  `rbgp rib --prefix P --explain` points out differences in state when
  ranking is off. If a cache is configured and routes can be exported but
  neither policy nor ranking uses the states, the daemon warns at startup
  and `rustbgpd --check` prints a note.
- A route server now passes a sender's `NO_ADVERTISE` to clients with
  [`interpret_rfc1997`](../docs/reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997)
  off (their default). See the upgrade notes for exceptions and opt-out.
- Reflector clients with unicast and VPN routes can receive their first
  unicast table and export policy changes in pages. Other neighbors get
  service between pages. This starts at 10,000 unicast routes for eligible
  update groups with one best path per prefix.
- After a restart, reflector clients that connect before the feeds return
  can get their tables sooner. The End-of-RIB wait is unchanged. Checking
  many ineligible Add-Path paths no longer ties up the RIB in one pass.
- A repeated start-of-refresh marker rechecks only new announcements unless
  there were more than 1,024 in that family since the last marker.
  Refresh cleanup, small FlowSpec updates with `validation = "rfc9117"` and
  reloads with many policies or datasets need less work.
- `--longer` on a `/32` IPv4 or `/128` IPv6 host is an exact lookup.
  Filtered unicast and FlowSpec listings stop on disconnect.
  `rbgp -j evpn` uses less memory.
- `rbgp config import` suggests settings for more untranslated lines.
  FRR settings that match built-in behavior, such as `bgp always-compare-med`,
  no longer cause a warning or exit 2. FRR imports set
  `honor_graceful_shutdown = true` and take `gr_peer_restart_time_max` and
  `gr_stale_routes_time` from `bgp graceful-restart stalepath-time`.
- `rustbgpd-wire` 0.31.0 adds `ParsedUpdate::end_of_rib_family`,
  `UpdateMessage::mp_reach_encodes_nlri`, `MpReachNlri::unicast` and
  `MpUnreachNlri::unicast`. `rustbgpd-fsm` 0.18.0 adds
  `NegotiatedSession::add_path_receive_args`. `rustbgpd-rpki` 0.13.0 drops
  `rustc-hash` and depends directly on `socket2`. See the
  [embedding guide](../docs/reference/embedding.md).
