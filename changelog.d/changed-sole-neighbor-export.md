### Changed

- A router with one full feed and no other neighbor needs about half the
  memory at its peak. In our test with 1,010,730 routes, the process peaked at
  672 MiB instead of 1,470 MiB, and a policy reload hardly raised it. If
  exactly one neighbor and no dynamic range is configured when its session is
  set up, rustbgpd exports to it directly instead of keeping a shared table
  of routes that it can't send. `rbgp neighbor ADDRESS` then shows
  `Update Group: sole_neighbor`. Routes don't change. A neighbor that you add
  later doesn't move the first one into a group.
