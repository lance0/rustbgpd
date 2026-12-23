### Fixed

- Aborting a confirmed config transaction, or letting it time out, no longer
  fails when a deleted static neighbor's router has reconnected through a
  `[[dynamic_neighbors]]` range. The rollback ends the dynamic session and puts
  the static neighbor back. A reload or transaction that adds a static neighbor
  at the address of a connected dynamic peer now replaces that peer instead of
  being refused, unless an operator disabled it. The transaction plan reports
  that case as rejected.
