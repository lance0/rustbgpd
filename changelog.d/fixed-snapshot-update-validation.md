### Fixed

- `rbgp diff snapshot from-bmp` and `from-bgp` check mandatory UPDATE
  attributes and next hops before comparing routes. They recognize the
  same End-of-RIB markers as the daemon. An empty MP withdrawal for IPv4
  unicast no longer makes an incomplete BMP capture look complete. BMP also
  reports unicast-only coverage for unrecognized negotiated families.
