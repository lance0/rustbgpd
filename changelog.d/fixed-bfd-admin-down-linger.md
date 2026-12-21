### Fixed

- Removing BFD from a neighbor now keeps sending `AdminDown` at the session's
  transmit interval for one detection time (RFC 5880 §6.8.16), so a lost first
  packet no longer turns a planned shutdown into a peer detection timeout. A
  new session for the same peer address stops the lingering transmissions at
  once, and daemon shutdown still sends one final `AdminDown` without waiting
  out the detection time.
