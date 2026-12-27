### Fixed

- A losing or late BGP session no longer clears the live peer's queue depth
  or slow flag. Retention, peer identity and missing-policy gauges now cover
  configured neighbors still waiting for a session or interface discovery.
  `bgp_peer_slow` and `bgp_peer_outbound_queue_depth` now start at 0 with the
  session instead of appearing after the first queued message.
- Malformed UPDATE counters include invalid lengths inside a complete UPDATE.
  EVPN and BGP-LS discard counters exclude errors that reset the session.
  `bgp_policy_eval_errors_total` was missing failed export evaluations that an
  update group shares. Each now counts once, not once per client, so
  `BgpPolicyEvalErrors` can fire for them.
- BLACKHOLE reports only active routes it can still manage. EVPN removes
  retired segment roles and counts filtered IP-VRF routes even when the
  status reader falls behind.
- The RPKI near-expiry alert now calls its time an estimate. During resync,
  the cache's latest interval can differ from the retained table's deadline.
- The `BgpSendHoldExpired` alert no longer says that every expiry ended the
  session. A writer can report one after its session already ended.
