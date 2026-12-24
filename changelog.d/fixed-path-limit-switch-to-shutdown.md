### Fixed

- Changing `max_prefix_action` to `"shutdown"` now also enforces
  `add_path.receive_max` and closes a session that is over it. Before, a session
  stayed up with a prefix that `"warning"` had let past that limit until the
  peer announced one more path ID.
