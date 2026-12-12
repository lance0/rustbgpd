### Added

- `bgp_session_crash_latched{peer,interface}` reports 1 while a repeated
  session-task crash latch holds the peer off, 0 otherwise; it is seeded and
  reaped with the other exact peer-identity gauges and follows the latch
  across an interface-only neighbor's learned-address moves.
- The shipped `BgpSessionCrashLatched` alert (critical) holds while that
  gauge is 1, with the same `bgp_peer_info` join as `BgpMaxPrefixLatched`.
  The latched peer reads `bgp_peer_admin_enabled` 0, so
  `BgpSessionNotEstablished` stays silent for it.
