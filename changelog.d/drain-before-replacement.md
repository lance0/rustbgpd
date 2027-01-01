### Fixed

- Replaced or rebound drained peers export `65535:0` immediately. Rotating a
  static TCP-AO keyring alongside an inherited hold change keeps the new ring
  through replacement.
- Moving a static peer between groups with equal TCP MSS retains clamp and
  membership until restart, not unrelated edits. For a new peer awaiting TCP
  MSS restart, reload preview skips BFD coordination; transactions still see
  the BFD edit.
- Deleting a dynamic range during OPEN blocks a second connection using its
  settings, not the first. After `rbgp neighbor ADDRESS delete`, a dynamic
  successor logs at group level. Transaction deletes still need reload or
  restart to clear logging overrides.
