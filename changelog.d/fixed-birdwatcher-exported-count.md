### Fixed

- The Birdwatcher adapter counts every address family in `routes.exported`, as
  it did in `routes.imported`. It counted IPv4 and IPv6 unicast only.
