### Fixed

- A failed policy reload no longer triggers a safety stop solely because a
  neighbor stayed down while its import policy changed and was restored.
  Rollback preserves any refresh the neighbor already owed.
