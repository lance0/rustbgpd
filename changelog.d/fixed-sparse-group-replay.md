### Fixed

- After large withdrawals, a new client joining a sparse update group can
  receive its initial routes in pages even below 10,000 live routes. Other
  peers no longer have to wait for a scan of every vacant slot on these joins.
