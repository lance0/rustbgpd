### Fixed

- **A dynamic neighbor could miss its timed restart after a prefix limit stop**
  if it replaced a disabled static neighbor in a configuration change that was
  still waiting for its confirmation, and a later change that removed
  `max_prefix_restart_seconds` was undone. It stayed down until an operator
  enabled it.
