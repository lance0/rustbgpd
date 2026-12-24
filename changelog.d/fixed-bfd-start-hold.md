### Fixed

- With non-strict BFD, a full session queue could leave a neighbor stopped
  or refusing incoming connections after a reload rollback, a brief remote
  `AdminDown` or a session replacement. `rbgp neighbor PEER enable` now
  lifts the hold in both directions until the next BFD failure. Strict
  mode still requires BFD permission.
