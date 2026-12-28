### Fixed

- If a reload changes TCP MD5, TCP-AO or `ttl_security` settings but cannot add
  or replace a neighbor, that neighbor's `max_prefixes_out_ipv4_unicast` and
  `max_prefixes_out_ipv6_unicast` limits no longer stay active. Before, they
  could limit a dynamic neighbor at the same address, even after you removed
  the failed neighbor from the file.
- After such a failure, a connected dynamic neighbor can already have more
  routes than its own limit allows. rustbgpd does not withdraw them. Live
  sessions then keep the limits of the failed reload until they restart. Look
  for `bucket="prefix_limit.activate"` in the log.
- If a neighbor is held down after a prefix-limit breach or repeated session
  crashes and its replacement fails, removing it from the file now clears the
  hold. Before, a neighbor added later at that address started disabled. The
  hold still stays while the file names the neighbor.
