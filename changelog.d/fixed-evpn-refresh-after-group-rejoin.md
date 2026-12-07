### Fixed

- An EVPN ROUTE-REFRESH could reset the requesting session with a Cease
  (Administrative Reset). This happened when, with `slow_peer_isolation`
  enabled, the peer was flagged slow and then rejoined its update group while
  a whole-table update was still queued, and the refresh arrived after that
  update drained but before the next resync. A refresh that arrived while an
  initial EVPN End-of-RIB was still owed was deferred and not affected. The
  refresh is now answered from the group's table.
