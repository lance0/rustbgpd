### Fixed

- When many neighbors reconnect together, a small unrelated unicast UPDATE
  can pass queued setup messages while the RIB builds the group's first
  table. Each neighbor's own UPDATEs still wait for its registration.
