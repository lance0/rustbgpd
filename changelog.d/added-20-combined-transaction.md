### Added

- [One transaction](../docs/reference/reload-matrix.md#neighbors-groups-and-policy-in-one-transaction)
  can change neighbors, groups, sets and policies together. Policy-only
  edits keep sessions. One confirmation, abort or expiry covers the set.
  History rollback can delete it together. If undo cannot restore every
  peer, the daemon exits 70 and restores the old config at startup.
