### Fixed

- Linux EVPN now limits IP-VRF probes, route observations and L3 adoption
  dumps to 30 seconds each. An incomplete dump does not publish a partial
  inventory. If a readiness probe fails, the daemon leaves installed L3
  routes, neighbors and FDB entries in place until it can check the VRF
  again. Replacing the request socket leaves multicast observers connected.
