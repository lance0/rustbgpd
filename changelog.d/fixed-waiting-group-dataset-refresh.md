### Fixed

- A client waiting for its first routing table now gets the current export
  policy after a dataset refresh. Since v0.85.0, a new update group waiting
  for replay capacity could send a newly denied route or omit a newly
  allowed one even after the refresh reported success.
