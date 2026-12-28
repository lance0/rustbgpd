### Fixed

- When a client with a large unicast table disconnects, EVPN and VPN updates
  from other clients are now processed while its routes are withdrawn. Before,
  one such update waited until the last unicast route was gone and held every
  later update from any client behind it. That took longer with a larger table
  and with more clients that have their own export policy. A small unicast
  update can now also go ahead of queued EVPN, VPN and FlowSpec updates of
  other clients.
