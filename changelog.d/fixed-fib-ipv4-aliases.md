### Fixed

- The Linux FIB now withdraws a recorded IPv4 BGP route even when a static
  route shares its table, metric and prefix. The order of the routes in a
  kernel dump no longer affects cleanup after restart or during shutdown.
