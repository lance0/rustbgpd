### Fixed

- Independent unicast updates can now proceed during large route cleanups when
  a peer disconnects before End-of-RIB without restarting again, or when a
  graceful restart leaves no family to retain. A reconnect still waits for
  the previous session's withdrawals.
