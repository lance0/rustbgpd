### Fixed

- A client waiting for its first routing table now gets the current export
  policy after a dataset refresh. Since v0.85.0, a group waiting for replay
  capacity could send a newly denied route or omit a newly allowed one even
  after the refresh reported success. The fix also covers tables prepared
  for a policy change but not yet used or discarded.
