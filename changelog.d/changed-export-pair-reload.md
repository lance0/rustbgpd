### Changed

- A reload that changes several export policies can now compare each
  eligible pair of old and new policies once across multiple RIB turns.
  More than 100 sessions in the same pair can switch before the RIB
  commits. If that step fails, the daemon restores every affected session
  before reporting successful rollback. See [policy changes](../docs/reference/operations.md).
