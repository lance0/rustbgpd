### Changed

- When one grouped unicast neighbor's send queue fills, the RIB can now
  record which routes it was sent without checking every route twice.
  Building the group's first recovery index still visits the whole table.
  [Recovery details](../docs/reference/rib-lifecycle.md).
