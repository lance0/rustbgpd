### Fixed

- On large routing tables, export-policy reloads and rollbacks now retry
  grouped unicast clients one at a time when they missed updates or could
  not accept the shared change. Other clients wait less for updates, but
  the reload itself can take longer. A single retry can still read the
  whole table.
