### Changed

- When a policy reload is refused, the rollback now restores one update group
  per RIB command instead of all moved groups in one, so the RIB no longer
  rebuilds several old tables in a single step. Groups that had already moved
  go back first. If a restore command also fails, the groups restored before it
  stay on their old policy and all clients keep a pending retry.
