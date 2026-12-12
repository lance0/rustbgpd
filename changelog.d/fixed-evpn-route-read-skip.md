### Fixed

- A Type 5 route is no longer withdrawn when one kernel route read leaves it
  out but a second read confirms it. A route-table change during a read could
  silently omit live prefixes, which briefly withdrew and re-advertised them.
