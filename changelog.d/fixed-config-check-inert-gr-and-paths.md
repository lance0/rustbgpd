### Fixed

- `rustbgpd --check` now warns when a neighbor or peer group disables
  `graceful_restart` while setting `llgr_stale_time`,
  `gr_peer_restart_time_max`, or `gr_stale_routes_time`. It also refuses
  relative `runtime_state_dir` values and `..` components in
  `runtime_state_dir` or `grpc_uds.path` (which previously caused startup to
  fail when binding `grpc_uds.path` or the default socket under
  `runtime_state_dir`).
