### Upgrade notes

- If you alert on `bgp_outbound_prefix_blocked_total` or
  `bgp_policy_routes_total{direction="export"}`, check the thresholds for
  clients at their outbound prefix maximum. Both counters now rise less when a
  withdrawal or a higher maximum makes room, because rustbgpd evaluates only
  routes that the client does not have, until the maximum is full. It still
  evaluates and counts the whole table if you remove the maximum or if the
  client has an outbound resync pending.
- `bgp_exact_export_rejections_total` and the log can show refusals that were
  missing before. If a client in an update group had more than 1,024 refused
  routes and its first table or resend in pages started over, rustbgpd kept
  the records of refused routes that were gone. It did not count or log the
  next refusal of such a route.
