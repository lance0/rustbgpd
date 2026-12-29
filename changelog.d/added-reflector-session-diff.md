### Added

- Compare VPNv4, VPNv6 and EVPN types 1–5 sent to the same reflector
  client with [`rbgp diff snapshot from-bgp` and `diff snapshots`](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection).
  The comparison requires both OPENs and End-of-RIB. `from-bmp` keeps
  AIGP and other optional non-transitive attributes and the Partial flag of
  community attributes, refuses a peer
  without a unicast family, and names a peer whose other families it
  leaves out. `from-mrt` refuses a dump with other route families.
