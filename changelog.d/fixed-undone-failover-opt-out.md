### Fixed

- A failed reload that had set `fast_external_failover = false` no longer
  leaves a session up on a link that went down during the reload. Undoing the
  reload now checks the link.
