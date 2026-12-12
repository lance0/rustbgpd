### Fixed

- On large routing tables, export-policy reloads and rollbacks now retry
  grouped unicast clients one at a time when they missed updates or could
  not accept the shared change. Other clients still get the shared update.
  A single retry can still read the whole table.
