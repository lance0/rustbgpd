### Fixed

- Linux EVPN now withdraws stale Type 5 resolution rows after a table move followed by a VRF rekey. It also retires unused nexthop groups when a route changes router MAC or an adopted FDB row is replaced, without deleting the replacement.
