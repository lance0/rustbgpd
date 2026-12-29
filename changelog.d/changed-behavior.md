### Changed

- A route server passes routes that one client sent with `NO_ADVERTISE` on to
  its other clients, as it does for `NO_EXPORT`, when
  [`interpret_rfc1997`](../docs/reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997)
  is off for the receiving client (the default there). A route is still
  withheld when import or export policy, or `honor_blackhole`, adds
  `NO_ADVERTISE`, even if the sender already attached it; other sessions
  withhold it too.
- Route-reflector clients with unicast and VPN routes can get their first
  unicast table, and the result of an export policy change, in pages. Other
  neighbors are served in between. This applies from 10,000 unicast routes to
  clients in an update group with one best path for each prefix; some cases
  still use one step.
- A neighbor that repeats its start-of-refresh marker no longer makes rustbgpd
  read its whole table, up to 1,024 announcements in a family since the last
  marker.
- Small FlowSpec updates with `[flowspec] validation = "rfc9117"`, and reloads
  with many policy files or datasets, need less work.
- `--longer` for an IPv4 `/32` or IPv6 `/128` is an exact lookup. Filtered
  unicast and FlowSpec listings stop when the client disconnects, and
  `rbgp -j evpn` uses less memory.
- `rbgp config import` names the rustbgpd setting for more lines that it does
  not translate. FRR lines that ask for what rustbgpd always does, such as
  `bgp always-compare-med`, are no longer reported and no longer cause exit code
  2.
- For FRR, `rbgp config import` now sets `honor_graceful_shutdown = true`, and
  sets `gr_peer_restart_time_max` and `gr_stale_routes_time` from
  `bgp graceful-restart stalepath-time`.
- `rustbgpd-wire` 0.31.0 adds `ParsedUpdate::end_of_rib_family`,
  `UpdateMessage::mp_reach_encodes_nlri`, `MpReachNlri::unicast` and
  `MpUnreachNlri::unicast`. `rustbgpd-fsm` 0.18.0 adds
  `NegotiatedSession::add_path_receive_args`. `rustbgpd-rpki` 0.13.0 drops
  `rustc-hash` and depends directly on `socket2`. See the
  [embedding guide](../docs/reference/embedding.md).
