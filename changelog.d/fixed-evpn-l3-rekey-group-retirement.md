### Fixed

- Linux EVPN now retires an unused nexthop group when an all-active Type 5 route moves to a new IP-VRF on the same route table and VXLAN device. Groups still referenced by kernel FDB rows are preserved.
