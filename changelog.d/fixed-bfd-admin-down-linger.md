### Fixed

- Removing BFD from a neighbor now keeps sending `AdminDown` for the remote
  peer's detection window (our detection multiplier times the largest of the
  `DesiredMinTx` in our last transmitted packet, the `RequiredMinRx` cached
  from that packet, and the remote's current `RequiredMinRx`, RFC 5880
  §6.8.16) at the larger of the negotiated interval and the current remote
  `RequiredMinRx` with normal jitter, so a lost first packet no longer turns a
  planned shutdown into a peer detection timeout. A window no longer than one
  retry interval is extended to two so at least one retry still fits. A peer
  advertising `RequiredMinRx = 0`, or a session already Down after detection
  expiry, gets only the immediate `AdminDown`. A new session for the same peer
  address stops the lingering transmissions at once, and daemon shutdown still
  sends one final `AdminDown` without waiting out the detection window.
