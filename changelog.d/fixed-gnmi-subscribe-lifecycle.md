### Fixed

- gNMI `POLL` and `STREAM` subscriptions now end with `UNAVAILABLE` when their
  gRPC listener shuts down or restarts, releasing their stream slots instead
  of continuing on the old connection. `Subscribe` now takes its 64-stream
  limit slot when the handler starts, and a first request frame must arrive
  within the one-minute streamed-request idle deadline; a silent stream no
  longer bypasses the limit, and an invalid first frame releases its slot.
