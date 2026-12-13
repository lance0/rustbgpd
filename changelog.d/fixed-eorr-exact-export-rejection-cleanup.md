### Fixed

- A route too large for a client's UPDATE messages left its refusal record behind
  when the sender dropped it during an Enhanced Route Refresh.
  `bgp_exact_export_rejections_total` then missed the next refusal of the same
  route. It now counts that refusal, except for a client with a pending resync.
- A client in an update group whose resync was pending could get a withdrawal
  for a route it was never sent because the route was too large for it.
