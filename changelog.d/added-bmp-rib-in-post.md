### Added

- [BMP collectors](../docs/cookbook/monitoring-feed.md) can add post-policy
  Adj-RIB-In (RFC 7854, L=1, O=0). Set `monitor = ["rib_in_post"]` alone or
  [with other views](../docs/reference/configuration.md#bmp). Only
  `rib_in_pre` mirrors raw UPDATEs. Connect and Peer Up replay accepted
  IPv4/IPv6 unicast and VPNv4/VPNv6 with live changes. As in pre-policy dumps,
  only negotiated families get End-of-RIB. The RFC 9069 Loc-RIB OPEN
  advertises all four, so all four markers remain. Peer Down ends the
  post-policy view even during graceful restart.
