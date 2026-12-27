### Upgrade notes

- Review dashboards and alerts on these series. No name or label changed, but
  some values mean something different:
  `bgp_policy_eval_errors_total{direction="export"}` now includes failures
  that an update group shares, so `BgpPolicyEvalErrors` can fire for a policy
  that already failed before. Malformed UPDATE counts include invalid inner
  lengths. EVPN and BGP-LS discard counts exclude errors that reset the
  session. EVPN counts of filtered IP-VRF routes can rise, and the count of
  active BLACKHOLE routes can drop.
- Update queries that use a missing series as a sign of a missing session.
  Peer identity, route retention and missing-policy gauges now exist for a
  configured neighbor before its first session. `bgp_peer_slow` and
  `bgp_peer_outbound_queue_depth` can read 0 even for a neighbor held down
  by `admin_down`. Check `bgp_peer_session_established` for session state.
  Series of retired EVPN segment roles disappear.
