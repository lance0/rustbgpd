### Fixed

- An EVPN ROUTE-REFRESH from a member that had just rejoined an update group
  could reset its session. A member that was flagged slow, left its group for
  the private path, and rejoined while a whole-table update was still queued
  kept its private hand-off record; a refresh that arrived after the update
  drained and before the next resync was refused for lack of a private feed,
  and the session was reset with a Cease (Administrative Reset). The refresh
  is now answered from the group's table.
