### Fixed

- **A dynamic neighbor could miss its timed restart after a prefix limit stop**
  if a configuration change deleted a disabled static neighbor, a dynamic
  neighbor connected from that address while the change still waited for its
  confirmation, and a later change that removed `max_prefix_restart_seconds` was
  undone. It stayed down until an operator enabled it.
