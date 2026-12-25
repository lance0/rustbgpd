### Fixed

- Raising an outbound prefix limit no longer leaves a client above it for a
  short time. This needed a slow client whose sent routes the daemon had no room
  to record, and a first limit that was raised before the client caught up. The
  replay after the raise now waits for the withdrawals the client is owed. A
  resync that already sent what the raise allows ends that replay, so the
  client is not sent the same routes twice.
