### Fixed

- After a planned restart, while one address family still waits for
  End-of-RIB, a client in a shared update group whose sent-route record found
  no space now gets only the change when a VPN route changes, when an IPv4 or
  IPv6 route changes beside a VPN family that waits, or when a local blackhole
  route of the waiting family changes that is not a host route. In v0.90.1 it
  got all routes of its released families again each time. See
  [known issues](../docs/reference/known-issues.md#resolved).
