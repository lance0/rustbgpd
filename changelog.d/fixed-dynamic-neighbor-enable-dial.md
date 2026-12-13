### Fixed

- The daemon no longer connects out to a dynamic neighbor that is enabled
  again after a disable, or that the timed restart releases after a prefix
  limit. Before, it dialed the neighbor and kept retrying, and the neighbor
  held its `dynamic_neighbor_limit` slot without a session.
  **Operator-visible:** `rbgp neighbor <addr> enable` still succeeds, and it
  now removes a disabled dynamic neighbor from the neighbor list, with its
  counters, as a normal close does. Its next connection creates it again. See
  [`[[dynamic_neighbors]]`](../docs/reference/configuration.md#dynamic_neighbors).
