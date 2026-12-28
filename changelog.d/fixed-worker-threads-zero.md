### Fixed

- Switching between `worker_threads = 0` and no `worker_threads` no longer
  needs a restart. Both mean the automatic thread count. Before, the plan
  showed a pending restart and `rbgp config apply` refused the change.
