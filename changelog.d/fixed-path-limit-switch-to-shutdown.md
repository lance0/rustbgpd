### Fixed

- Changing `max_prefix_action` to `"shutdown"` now also enforces
  `add_path.receive_max`. Before, a session stayed up with a prefix that
  `"warning"` had let past that limit until the peer announced one more path
  ID, and with a path that `"block"` withheld and `retain_pre_policy` kept
  until the next policy change.
