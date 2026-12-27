### Upgrade notes

- Use the unicast `bgp_rib_loc_prefixes` series if you compared
  `GetHealth.total_routes` or `rbgp health` with a unicast count. The field
  now counts best routes across all families.
- Look for a send-hold expiry (code 8, subcode 0) on the session loss, not
  among sent NOTIFICATIONs. Sent events, `notifications_sent`,
  `bgp_notifications_sent_total` and the NOTIFICATION part of
  `bgp_messages_sent_total` count only frames that the writer accepted, so
  they can be lower than before.
- Accept an empty `old_state` with a nonempty `new_state` on session events.
  It reports the current state of a connection that became the primary one.
  In BFD and FIB watches, `missed_count` also includes events that were lost
  before your filter applied.
- Handle two new gRPC errors. `ListRejectedRoutes` returns `ABORTED` with
  the reason `WALK_INVALIDATED` for a page token from before a session
  reset: discard the pages and restart.
  `ExplainAdvertisedRoute` returns `FAILED_PRECONDITION`, and `rbgp` exits
  with 1, for a VPN or labeled unicast family with Add-Path send.
