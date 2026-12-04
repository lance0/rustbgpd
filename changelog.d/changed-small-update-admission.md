### Changed

- A peer with no unfinished route input can still queue one small UPDATE
  without waiting for other peers. Further small UPDATEs share the fleet
  budget in units of at least 16 routes, limiting how many can queue ahead
  of another peer's UPDATE during a refresh burst.
