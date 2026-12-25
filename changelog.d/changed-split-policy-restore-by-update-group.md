### Changed

- When a policy reload is refused, the rollback now restores one update group
  per RIB command instead of all moved groups in one, so the RIB no longer
  rebuilds several old tables in a single step. For each old policy, the
  groups that had already moved go back before the refused one, and clients
  without an update group go back together last. If a restore command also
  fails, the clients restored before it stay on their old policy and all
  clients keep a pending retry.
