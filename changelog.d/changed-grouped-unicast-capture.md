### Changed

- When one client of an update group falls behind and its send queue fills,
  the RIB can now record which routes the client already has without checking
  every route twice. The first such record of a group still reads the whole
  table. [Recovery details](../docs/reference/rib-lifecycle.md).
