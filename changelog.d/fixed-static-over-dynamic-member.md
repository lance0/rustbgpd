### Fixed

- Aborting a confirmed config transaction, or letting it time out, no longer
  fails when a deleted static neighbor's router has reconnected through a
  `[[dynamic_neighbors]]` range. The rollback ends the dynamic session and puts
  the static neighbor back. A reload or transaction that adds a static neighbor
  at the address of a connected dynamic peer now ends that peer's session and
  replaces it instead of being refused, unless an operator disabled it. A
  transaction plan rejects adding a static neighbor at the address of a dynamic
  peer that an operator disabled; enable that peer first.
