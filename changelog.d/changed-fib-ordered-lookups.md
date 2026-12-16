### Changed

- Linux FIB reconciliation compares matching routes in key order. On a local
  table with one million IPv4 routes and 20 changes per second, a full pass
  took about 3.6 seconds instead of 3.9 seconds.
