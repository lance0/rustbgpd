### Changed

- A route server with per-client best paths now also encodes the routes of a
  policy reload while it builds the new table in pages. The last step only
  compares the longest message with each client's limit and sends the routes
  without copying them, except for a client that a selection hold or a refused
  route sets apart, so it blocks other RIB work for less time. If that message
  does not fit a client, the last step encodes the whole table once more, or
  twice if it fits the first client but not a later one, and adds one
  `bgp_rib_paced_fallback_total{job="reload_build",cause="proof_state"}`.
