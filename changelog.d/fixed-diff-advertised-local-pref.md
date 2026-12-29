### Fixed

- `rbgp diff advertised` no longer reports every route to an eBGP neighbor as
  changed when import policy sets `LOCAL_PREF`, as the route-server example
  does. No UPDATE to an eBGP neighbor carries that attribute, so the command
  leaves it out on both sides for such neighbors. For an iBGP neighbor an absent
  value counts as 100, which is what rustbgpd sends; other `LOCAL_PREF`
  differences are still reported. If a route to an iBGP neighbor is LLGR-stale,
  the command exits 2 unless you ignore both `local_pref` and `communities`.
  Their values depend on a capability that the API does not report. The
  command now also calls `GetGlobal`, which needs the same access as
  `ListNeighbors`.
