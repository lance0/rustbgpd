### Fixed

- A daemon stop no longer withdraws the routes of the neighbors it has just
  closed from neighbors that are still up. The sessions close in batches, so
  with more than 64 neighbors, or one that closed slowly, a neighbor that keeps
  the routes through a restart (RFC 8538) could first be told to remove some of
  them.
