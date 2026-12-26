### Fixed

- A live change to a neighbor's settings, such as `remove_private_as` or a
  prefix limit, no longer takes effect after it was reported as failed. A
  session too busy to take the change within 500 ms kept it queued and applied
  it later, while the daemon still showed the old setting.
  **Operator-visible:** when a session does not take such a change in time, it
  keeps its old settings. An edit that changes only settings is then rejected,
  or undone on the neighbors that had already taken it, instead of ending in an
  unknown state that stops the daemon. A dataset reload is undone in the same
  way when a session does not take its route refresh request in time. A
  `SoftResetIn` request that times out in the queue no longer sends its
  ROUTE-REFRESH later; repeat the request.
