### Changed

- **Operator-visible:** a neighbor or dynamic range with
  `slow_peer_isolation = true` and an effective `slow_peer_duration = 0` is
  refused, since isolation could never start. Before an upgrade, set a duration
  above 0 or turn isolation off.
- `v4_aggregation_len` and `v6_aggregation_len` in `[inbound_admission]` are
  checked with `enabled = false` too. Use 8–32 for IPv4 and 16–128 for IPv6.
- Every peer group's `slow_peer_threshold_pct` must be 1–100, even if the
  group is unused, serves only dynamic ranges or all its neighbors override
  the value. Remove an invalid setting or correct it before upgrading.
- The config JSON Schema now includes more numeric limits, including BFD
  intervals, Graceful Restart timers and FIB path counts. Use `rustbgpd
  --check` for limits that depend on other settings.
