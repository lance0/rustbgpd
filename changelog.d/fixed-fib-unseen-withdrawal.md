### Fixed

- A unicast FIB withdrawal now rechecks missing rows instead of sending a
  delete that could remove another program's IPv6 nexthop-object route.
