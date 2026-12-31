### Fixed

- Birdwatcher returns HTTP 502 for the entire neighbor inventory when two
  interfaces use the same IPv6 link-local peer address. This also affects
  requests for unrelated peers that need the inventory.
