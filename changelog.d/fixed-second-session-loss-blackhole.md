### Fixed

- A Graceful Restart helper could keep a deleted blackhole route when its
  neighbor's session dropped twice in quick succession while route selection
  was still held after a restart. The route is now withdrawn on the next
  session.
