### Changed

- A route reflector does less work when a grouped VPN client falls behind,
  changes export policy or requests a route refresh. These operations can
  still delay other clients while the RIB walks a large VPN table.
