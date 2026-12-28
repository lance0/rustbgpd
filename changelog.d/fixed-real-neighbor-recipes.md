### Fixed

- `rbgp rib advertised --explain` now warns about IPv4-mapped next hops on
  IPv6 routes and points to Extended Next Hop negotiation when encoding an
  IPv4 route with an IPv6 next hop fails. The [route-server guide](../docs/cookbook/route-server.md#failure-modes)
  explains how to check what the member accepted. The shadow pilot now uses
  the client role for an incumbent feed. The hosting example includes locally
  injected best routes and outbound updates in its BMP feed.
- The [reflector starter](../examples/route-reflector/config.toml) binds its
  peering loopback. The unknown-peer warning now suggests checking the remote
  source address first. The [VTEP setup](../docs/how-to/evpn-vtep-setup.md)
  disables remote MAC learning on the VXLAN bridge port as well as tunnel
  endpoint learning on the VXLAN device.
- The send-only FlowSpec controller example rejects competing inbound rules.
  The mitigation and interface-only examples explain the additional settings
  required to exchange IPv6 unicast.
  The guides distinguish reflected updates from receiver support for
  EVPN withdrawals and FlowSpec rules.
