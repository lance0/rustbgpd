### Fixed

- `rbgp diff advertised` no longer reports every route to an eBGP neighbor as
  changed when import policy sets `LOCAL_PREF`, as the route-server example
  does. No UPDATE to an eBGP neighbor carries that attribute, so the command
  leaves it out on both sides for such neighbors. For an iBGP neighbor an absent
  value counts as 100, which is what rustbgpd sends; other `LOCAL_PREF`
  differences are still reported. The command now also calls `GetGlobal`, which
  needs the same access as `ListNeighbors`.
