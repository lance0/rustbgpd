### Fixed

- `rbgp gshut`, and `refresh-out` to a neighbor without Enhanced Route
  Refresh, no longer hold up the other neighbors' updates while they send a
  large unicast table again to a neighbor outside the update groups, such as
  one with Add-Path send or the only neighbor. From 10,000 routes, the table
  goes out in pages. The same applies when such a neighbor has read too
  slowly to follow the list of changed routes.
