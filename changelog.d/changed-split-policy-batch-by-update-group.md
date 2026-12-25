### Changed

- A policy reload that changes clients in more than one update group now sends
  one RIB batch per group instead of one mixed batch, so the RIB can build each
  group's table in pages. Groups commit in first-member order, ungrouped
  members last. A failure still rolls back every group it reached. If a later
  group fails, clients of the groups before it receive the new routes and then
  the old ones again, and their export policy counters include both passes.
