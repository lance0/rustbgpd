### Changed

- When route selection resumes after a planned restart, the RIB makes room for
  the best paths of the first address family once, before it sends anything.
  Before, a table of a million routes was moved to a larger one while the
  routes went out, which held up other RIB work for up to about 50 ms. If a
  route was selected before then, for example one that was injected during the
  restart, the table grows as before. It also does for the second address
  family.
