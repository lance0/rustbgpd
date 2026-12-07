### Changed

- When an export-policy reload prepares a group that already serves peers,
  the RIB can check its routes before the commit instead of walking the
  whole table during the commit. Canceling preparation leaves those peers
  on their existing table.
