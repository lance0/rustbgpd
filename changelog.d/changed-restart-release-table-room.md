### Changed

- When route selection resumes after a planned restart, the RIB makes room for
  the best paths of all held prefixes at once, if no route was selected before
  then. Before, a table of a million routes was moved to a larger one during
  the release, which held up other RIB work for up to about 50 ms. A route
  injected during the restart is selected at once, so the table then grows as
  before.
