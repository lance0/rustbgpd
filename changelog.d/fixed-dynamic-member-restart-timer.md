### Fixed

- **A dynamic neighbor could miss its timed restart after a prefix limit stop**
  if a confirmed configuration change deleted a disabled static neighbor, a
  dynamic neighbor connected from that address before the change was
  confirmed, and a later change that removed `max_prefix_restart_seconds` was
  undone. It stayed down until an operator enabled it.
