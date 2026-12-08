### Changed

- Up to 16 peers at a time can write shared export updates, including ordinary
  route changes, policy reloads, peer joins, route-refresh replies and initial
  replay pages. A peer waiting for writer capacity gives up its slot; peers
  waiting for a slot can still answer state queries and route-refresh commands.
