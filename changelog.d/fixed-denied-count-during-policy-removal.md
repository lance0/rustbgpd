### Fixed

- A `per_client_best` client could get too low an
  `export_policy_routes_denied` count when a reload removed its export policy
  while it had fallen behind or had asked for a route refresh. The routes sent
  to the client and its list of rejected routes were right.
