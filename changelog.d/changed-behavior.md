### Changed

- **IPv4/IPv6 unicast no longer ranks by RPKI or ASPA by default.** Policy
  sees both. Read [ADR-0149](../docs/adr/0149-opt-in-validation-ranking.md)
  and Upgrade notes first. `ExplainBestPath`, CLI JSON and MCP
  `rbgp_explain_best_path` report `rank_by_validation`. `rbgp rib --prefix P
  --explain` shows differences even with ranking off. With caches and exports
  but no validation policy or ranking, expect a startup warning and `--check`
  note.
- Route servers relay client `NO_ADVERTISE` to other clients by default
  ([`interpret_rfc1997`](../docs/reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997)
  off). See Upgrade notes for exceptions.
- Other peers get service between reflector unicast table or export pages even
  with VPN routes. Add-Path scans pause between batches of ineligible paths.
- Repeated start-of-refresh rechecks only announcements since the last marker
  for that peer and family. Above 1,024 it rescans the table. Refresh cleanup,
  small RFC 9117 FlowSpec updates and large policy or dataset reloads take
  less work.
- Live import and `rustbgpd --check-mrt` reject next hops matching the
  configured local address or local IPv6 next hop.
- `--longer` on `/32` or `/128` finds the host. Filtered unicast and FlowSpec
  lists stop on disconnect. `rbgp -j evpn` uses less memory.
- `rbgp config import` no longer warns or exits 2 on FRR equivalents like `bgp
  always-compare-med`. It enables `honor_graceful_shutdown` for FRR and sets
  `gr_peer_restart_time_max` and `gr_stale_routes_time` from `stalepath-time`.
- [Rust APIs](../docs/reference/embedding.md): wire 0.31.0 adds
  `ParsedUpdate::end_of_rib_family`, `UpdateMessage::mp_reach_encodes_nlri`,
  `MpReachNlri::unicast`, `MpUnreachNlri::unicast`,
  `UpdateMessage::try_build_monitoring_announcement` and
  `encode_prefix_sid_l3_service`. fsm 0.18.0 adds
  `NegotiatedSession::add_path_receive_args`. rpki 0.13.0 drops `rustc-hash`
  and depends directly on `socket2`.
