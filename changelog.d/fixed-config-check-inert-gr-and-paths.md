### Fixed

- `rustbgpd --check` now warns when a neighbor or peer group disables
  `graceful_restart` while setting `llgr_stale_time`,
  `gr_peer_restart_time_max`, or `gr_stale_routes_time`, and refuses relative
  `runtime_state_dir` values or `..` components in `runtime_state_dir` and
  `grpc_uds.path` instead of failing at daemon startup.
