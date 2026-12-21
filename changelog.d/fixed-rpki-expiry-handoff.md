### Fixed

- RPKI origin validation no longer briefly accepts VRP or ASPA data whose
  cache expire interval elapsed before the manager applied it, and an RTR
  response that completes after the transaction deadline is rejected as a
  timeout instead of published.
