### Changed

- Reloads repeat less work when a config has many policy files, datasets or
  inline policies. Saving a history entry now reads only the newest entry to
  find a duplicate, not every retained one.
- You can switch between `worker_threads = 0` and no `worker_threads` without a
  restart. Both mean the automatic thread count. Before, the plan showed a
  pending restart and `rbgp config apply` refused the change.
