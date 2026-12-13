### Upgrade notes

- A relative `runtime_state_dir`, or one containing `..`, no longer loads.
  Configs like that could start when an explicit `grpc_uds.path` was set or
  only TCP was used; write the absolute path of the same directory before
  upgrading so the daemon keeps its saved state. `rustbgpd --check` reports
  the error.
