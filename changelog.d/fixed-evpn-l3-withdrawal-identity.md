### Fixed

- Linux EVPN L3 cleanup remembers which IP-VRF installed a neighbor after
  the last route using it is withdrawn. Retries and shutdown leave a
  replacement row alone rather than deleting it using the old address or
  interface index. If the VRF or its VXLAN device is missing, cleanup waits
  until it can verify the device again. If it never returns, the daemon
  leaves the rows untouched, including at shutdown.
