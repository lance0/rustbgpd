### Fixed

- The daemon no longer deletes or replaces another program's BGP route in an
  IP-VRF table that uses a kernel nexthop object. If such a route had the same
  gateway as the daemon's own Type 5 route, it was taken for the daemon's own.
