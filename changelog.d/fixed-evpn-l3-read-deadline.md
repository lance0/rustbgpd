### Fixed

- Linux EVPN now limits IP-VRF probes, route observations and L3 adoption
  dumps to 30 seconds each. An incomplete dump is discarded instead of being
  treated as an empty table. Replacing the request socket leaves multicast
  observers connected. L3 write behavior is unchanged.
