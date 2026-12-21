### Fixed

- When a peer restarts again before finishing an earlier graceful restart,
  rustbgpd now handles its retained routes the same way whether the new
  session arrives before or after the old one ends:
  - A route the peer refreshed after LLGR began stays until End-of-RIB or the
    stale timer when the new session lists the family for Graceful Restart
    but not LLGR. It was withdrawn when the new session came up.
  - A stale route is withdrawn at once when the new session drops the family
    from Graceful Restart. It could stay when the new session arrived first.
  - Withdrawing a family that is no longer retained also ends its long-lived
    stale timer. `bgp_gr_active_peers` could stay at 1 with no routes left.
