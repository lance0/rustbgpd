### Fixed

- After `rbgp neighbor ADDRESS delete`, a new dynamic member at that address
  now logs at the group level instead of inheriting the deleted override.
  For deletions by config transaction, reload or restart the daemon to
  clear the old level.
