### Changed

- **Operator-visible:** a neighbor or dynamic range with
  `slow_peer_isolation = true` and an effective `slow_peer_duration = 0` is
  refused, since isolation could never start. Before an upgrade, set a duration
  above 0 or turn isolation off.
- `v4_aggregation_len` and `v6_aggregation_len` in `[inbound_admission]` are
  checked with `enabled = false` too, and `slow_peer_threshold_pct` is checked
  in a peer group without members.
- The published config JSON Schema now states the daemon's fixed numeric
  limits, so an editor marks a value that the daemon would refuse. Limits that
  depend on another key stay out of it.
