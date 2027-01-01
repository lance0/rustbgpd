### Added

- [BMP collectors](../docs/cookbook/monitoring-feed.md) can receive
  post-policy Adj-RIB-In for accepted IPv4/IPv6 unicast and VPNv4/VPNv6 routes
  (RFC 7854, L=1, O=0). Connect and Peer Up trigger a table with live changes
  interleaved before End-of-RIB. Peer Down ends the view even during graceful
  restart.
  **Operator-visible:** set `monitor = ["rib_in_post"]` alone or [with other
  views](../docs/reference/configuration.md#bmp). Only `rib_in_pre` enables
  raw UPDATE mirroring.
