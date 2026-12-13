### Fixed

- If a sequential reload removes a peer with graceful shutdown enabled and
  cannot start its replacement, `rbgp config last-reload` now reports
  `known_partial` and lists the removal under
  `neighbors.removed_for_failed_replacement`. The daemon no longer exits
  trying to restore graceful shutdown on the missing peer.
