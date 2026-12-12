### Fixed

- `BgpListener::run` now serves inbound authentication and TCP-AO key-rotation
  control commands while the accept queue is full or while backing off on
  resource exhaustion, holding at most one accepted connection until a queue
  slot opens instead of blocking the control channel.
