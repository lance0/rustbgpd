### Changed

- Route-server clients using per-client best can share more export-policy
  reload work. Clients that may need a different fallback route still get
  an individual update when the alternatives change.
