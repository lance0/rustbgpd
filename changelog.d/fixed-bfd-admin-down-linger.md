### Fixed

- Removing BFD from a neighbor now keeps sending `AdminDown` for the remote
  peer's detection window (our detection multiplier times the last negotiated
  outbound transmit interval, RFC 5880 §6.8.16) at that interval with normal
  jitter, so a lost first packet no longer turns a planned shutdown into a peer
  detection timeout. A peer advertising `RequiredMinRx = 0`, or a session
  already Down after detection expiry, gets only the immediate `AdminDown`. A
  new session for the same peer address stops the lingering transmissions at
  once, and daemon shutdown still sends one final `AdminDown` without waiting
  out the detection window.
