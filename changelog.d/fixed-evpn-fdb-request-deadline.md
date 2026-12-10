### Fixed

- Linux EVPN no longer waits indefinitely for an FDB request reply. After a
  lost write acknowledgement, the reconciler checks a fresh FDB dump before
  issuing dependent writes. Replacing the request socket leaves multicast
  observations connected. This does not change L3 or nexthop requests.
