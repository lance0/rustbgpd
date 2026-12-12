### Fixed

- A Type 5 route is now kept until a lookup proves it gone, for at most three
  complete reads that miss it. A kernel route read can silently leave out live
  prefixes while the table changes; the daemon no longer withdraws and
  re-advertises them on that one read. If a policy rule answers from another
  table, the route is treated as unproven and kept.
