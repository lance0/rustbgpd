### Changed

- When route selection resumes after a planned restart, the RIB makes room for
  the best paths of all held prefixes at once. Before, a table of a million
  routes was moved to a larger one during the release, which held up other RIB
  work for up to about 50 ms.
