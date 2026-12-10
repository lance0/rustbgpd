### Fixed

- Linux EVPN bounds request waits for single-destination, peer-sync and flood
  FDB entries. After a lost write acknowledgement, the reconciler checks a
  fresh FDB dump before issuing dependent writes. Replacing the request socket
  leaves multicast observations connected. L3, FDB nexthop-group programming
  and raw nexthop requests are unchanged.
