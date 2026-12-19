### Changed

- The Loc-RIB stores unicast best routes separately from its prefix index.
  Large IPv4 tables can use less memory just after the index grows. The
  benefit depends on table size. Withdrawals leave space for future routes.
