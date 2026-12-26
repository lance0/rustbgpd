### Changed

- The RIB uses less memory for VPNv4, VPNv6 and EVPN routes. This covers the
  VPN routes received without Add-Path or with path ID zero, the best VPN and
  EVPN routes, and the VPN routes sent to clients and update groups. In a test
  with two sources and no clients, received and best VPNv4 routes took 273
  instead of 437 bytes per received path, and EVPN routes 256 instead of 358.
  Adding routes to the best and sent tables took 0.55 to 0.84 of the time in
  tests with 100,000 to 150,000 routes. When such a table grows, its routes stay
  in place, so the pause took 0.10 to 0.42 of the time. Removing routes costs
  more: taking all VPN routes out of a table of sent routes took 8 to 11%
  longer, and replacing or removing the best EVPN routes of a neighbor that
  leaves 2 to 4% longer.
