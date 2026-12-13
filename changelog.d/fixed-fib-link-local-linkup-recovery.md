### Fixed

- Kernel FIB routes using a link-local IPv6 gateway (both IPv6 unicast and
  IPv4-via-IPv6-link-local) now recover within seconds after an interface
  flaps while the BGP session stays up, instead of waiting up to 30 seconds
  for the next periodic reconciliation pass.
