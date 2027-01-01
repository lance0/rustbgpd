### Changed

- **IPv4 and IPv6 unicast no longer rank by RPKI or ASPA by default.** Policy
  still sees both. See
  [ADR-0149](../docs/adr/0149-opt-in-validation-ranking.md) and the upgrade
  notes before upgrading any router. `ExplainBestPath`, CLI JSON and MCP
  `rbgp_explain_best_path` report `rank_by_validation`; `rbgp rib --prefix P
  --explain` notes differences even with ranking off. With a cache and exports
  but no policy or ranking using validation, expect a startup warning and a
  `--check` note.
- Route servers pass a sender's `NO_ADVERTISE` to clients with
  [`interpret_rfc1997`](../docs/reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997)
  off (default). See upgrade notes for exceptions.
- Other peers get service between pages of a reflector client's unicast table
  or export changes, even with VPN routes. Add-Path scans now pause between
  batches of ineligible paths.
- Repeated start-of-refresh markers recheck only new announcements up to 1,024
  per family since the last marker. Refresh cleanup, small RFC 9117 FlowSpec
  updates and large policy or dataset reloads take less work.
- Live import and `rustbgpd --check-mrt` reject next hops matching the
  configured local address or local IPv6 next hop.
- `--longer` on `/32` or `/128` looks up the host. Filtered unicast and
  FlowSpec listings stop on disconnect. `rbgp -j evpn` uses less memory.
- In `rbgp config import`, FRR built-in equivalents such as `bgp
  always-compare-med` no longer warn or cause exit 2. FRR imports enable
  `honor_graceful_shutdown` and set `gr_peer_restart_time_max` and
  `gr_stale_routes_time` from `stalepath-time`.
- [Rust APIs](../docs/reference/embedding.md): wire 0.31.0 adds
  `ParsedUpdate::end_of_rib_family`, `UpdateMessage::mp_reach_encodes_nlri`,
  `MpReachNlri::unicast` and `MpUnreachNlri::unicast`; fsm 0.18.0 adds
  `NegotiatedSession::add_path_receive_args`. rpki 0.13.0 drops `rustc-hash`
  and depends directly on `socket2`.
