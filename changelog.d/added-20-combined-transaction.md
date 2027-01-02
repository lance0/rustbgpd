### Added

- [One config transaction can change neighbors, peer groups and policy
  together](../docs/reference/reload-matrix.md#neighbors-groups-and-policy-in-one-transaction).
  It can also edit a neighbor's own policy or chain, and a history rollback can
  delete neighbors with their groups and policies. All of it applies or none
  does, and one confirmation covers it. Plans refused these edits before as
  `mixed transaction families`. Neighbors that only get a new policy keep their
  session. If an abort or the confirmation timer cannot bring every neighbor
  back, the daemon exits with status 70 and its next start restores the earlier
  config.
