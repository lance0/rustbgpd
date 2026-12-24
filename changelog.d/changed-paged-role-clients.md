### Changed

- A client configured with the BGP Role `route_server` or `provider` now gets
  its first table [in
  pages](../docs/reference/rib-lifecycle.md#session-comes-up) whenever a client
  without a role would. The RIB handles other work between pages, where a large
  table used to hold it for one long turn. The routes and attributes sent are
  the same. The roles `route_server_client`, `customer` and `peer` can withhold
  routes and still use one turn, unless the client has Add-Path send.
