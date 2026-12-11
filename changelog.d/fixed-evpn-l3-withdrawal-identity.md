### Fixed

- Linux EVPN L3 cleanup remembers which IP-VRF installed a neighbor after
  the last route using it is withdrawn. Retries and shutdown leave a
  replacement row alone rather than deleting it using the old address or
  interface index.
