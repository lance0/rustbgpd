### Fixed

- Peer manager now batches import-roster updates to one publication per group
  of ordinary session notifications, before their retirement waits, avoiding
  quadratic roster rebuilds and sorts during mass dynamic peer disconnects.
  Inbound reconnects still publish once per accepted connection.
