### Fixed

- The daemon never connects out to a dynamic neighbor any more. It did so after
  an `enable` that followed a disable, after the timed restart that follows a
  prefix limit, when BFD came back up right after its down, and when a policy
  change was still running as the neighbor's connection was lost. In the first
  two cases it kept retrying, and the neighbor held its
  `dynamic_neighbor_limit` slot without a session.
  **Operator-visible:** `rbgp neighbor <addr> enable` still succeeds, and it
  now removes a disabled dynamic neighbor from the neighbor list, with its
  counters, as a normal close does. Its next connection creates it again. See
  [`[[dynamic_neighbors]]`](../docs/reference/configuration.md#dynamic_neighbors).
