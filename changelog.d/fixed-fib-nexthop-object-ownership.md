### Fixed

- The Linux unicast FIB no longer claims, replaces or deletes another
  program's IPv4 or IPv6 route that uses a nexthop object (`nhid`), even
  when its gateway matches a route rustbgpd previously installed.
