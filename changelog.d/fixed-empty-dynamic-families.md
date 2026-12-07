### Fixed

- Configuration validation now rejects a dynamic neighbor range or an explicitly
  IPv4-unicast-only peer group when `disable_ipv4_unicast = true` leaves no
  family to negotiate. Previously the configuration passed `--check` but peers
  using that empty family set could not establish a session. The
  `AddDynamicNeighbor` RPC now refuses such a range too.
