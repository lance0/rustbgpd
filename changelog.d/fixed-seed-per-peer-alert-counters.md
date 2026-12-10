### Fixed

- The per-peer event counters behind the `increase(...) > 0` alerts are
  now seeded at 0, so a series born by its first event still pages:
  `bgp_send_hold_expirations_total` and `bgp_max_prefix_exceeded_total`
  at peer provisioning, and the RIB-written
  `bgp_outbound_route_drops_total` when the RIB binds a session's
  source context. `increase()` cannot see the increment that creates a
  series, so a peer's first send-hold expiry, max-prefix breach, or
  outbound drop previously never paged; only later events did. Seeded
  series are removed with the peer's other metric series when it is
  deleted, and re-seeded for a new session at the same address.
  **Operator-visible:** the metrics exposition gains a
  `…_total{peer="…"} 0` series per provisioned peer for these three
  counters; the promtool test fixture now pins the unseeded
  first-event shape staying quiet, documenting why the seeding exists.
