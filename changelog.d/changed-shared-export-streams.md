### Changed

- Limit how many peers can send shared export updates at once during a large
  reload. A peer waiting for writer capacity gives up its slot so other peers
  can continue. Waiting peers can still answer state queries and route-refresh
  requests.
