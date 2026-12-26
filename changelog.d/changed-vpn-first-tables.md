### Changed

- A client with its own table of VPN or EVPN routes gets a first table of at
  least 10,000 routes in pages, so other neighbors are served in between. With
  RT-Constrain, the daemon does not read this table until the client asks for a
  Route Target. Some clients still get it in one step: VPN clients in an update
  group, clients with VPN Add-Path or an outbound prefix limit, and clients that
  are owed other routes at that moment.
