### Changed

- A neighbor with `slow_peer_isolation = true` and an effective
  `slow_peer_duration = 0` (including a duration inherited from its peer
  group) is now refused at config load and on runtime config updates;
  `slow_peer_isolation` requires `slow_peer_duration > 0`. A saved config
  with this combination stops loading and must set a positive duration or
  disable isolation.
- `[global.telemetry.grpc_tcp]` with `enabled = false` and no
  `[global.telemetry.grpc_uds]` table is accepted again: the implicit local
  socket keeps running, matching the documented default.
- `[inbound_admission]` `v4_aggregation_len` and `v6_aggregation_len`
  bounds are validated even while `enabled = false`.
