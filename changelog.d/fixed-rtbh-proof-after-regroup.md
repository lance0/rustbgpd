### Fixed

- A peer that reconnects and rejoins an update group during Graceful Restart
  selection deferral no longer waits for release to receive a new RTBH host
  route when recovery proof runs out of space after the join and the counts
  still show that the peer does not have the route.
