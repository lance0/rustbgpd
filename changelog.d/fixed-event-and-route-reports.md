### Fixed

- Sent NOTIFICATION events, `notifications_sent`, `bgp_notifications_sent_total`
  and the NOTIFICATION series of `bgp_messages_sent_total` require the writer
  to accept the frame. Acceptance does not prove delivery. Send-hold expiry
  appears in the Established session loss reason as 8/0, not a sent frame.
- Session events keep the neighbor's interface. An empty `old_state` on a
  state change marks the new primary's promotion snapshot. gNMI ON_CHANGE
  ignores pending candidates. BFD and FIB watchers see upstream losses
  separately from events they missed as slow subscribers.
- `GetHealth.total_routes` counts best routes across all families, not just
  unicast. If a rejected-route listing returns `ABORTED` after a reset,
  restart from the first page rather than combining two sessions.
- Peer-scoped best-path explanations no longer add policy hits or label a
  route filtered just because the peer does not use Add-Path. For VPN or
  labeled unicast with Add-Path send, export explain returns `FAILED_PRECONDITION`
  instead of guessing. Use the advertised route listing to see the paths.
