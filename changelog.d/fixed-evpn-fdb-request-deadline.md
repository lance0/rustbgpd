### Fixed

- Linux EVPN bounds request waits for single-destination, peer-sync and flood
  FDB entries. After a lost write acknowledgement, the reconciler checks a
  complete FDB dump before issuing dependent writes. If only the VXLAN
  forwarding leg was repaired, confirming it does not claim the bridge
  entries. Replacing the request socket leaves multicast observations
  connected. L3, FDB nexthop-group programming and raw nexthop requests
  are unchanged.
