### Fixed

- Path IDs that `max_prefix_action = "block"` withheld because of
  `add_path.receive_max` no longer stay missing after a reload to `"warning"`,
  which lets them in. If the session has not kept them, it now requests a route
  refresh for the family. Without Route Refresh it logs that the neighbor has to
  announce its routes again or the session has to be reset.
