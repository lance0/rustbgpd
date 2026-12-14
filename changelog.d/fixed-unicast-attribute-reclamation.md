### Fixed

- After a peer withdraws or replaces unicast routes, rustbgpd now reclaims
  unused attributes once it updates the routes advertised to clients. Previously,
  those attributes could stay in memory until another routing change.
