### Fixed

- Linux EVPN now recovers a multihomed MAC whose nexthop-group write the
  kernel refused while the daemon was still starting. Such a refusal kept
  the periodic nexthop check off, so lost nexthops were never restored and
  the MAC stayed without a VXLAN forwarding entry until it changed or the
  daemon restarted.
