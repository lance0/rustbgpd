### Fixed

- A BMP collector that closes an idle TCP connection is now detected and
  reconnected without waiting for the next BGP update, so the first event after
  a collector restart is not written to a dead connection.
- Coordinated shutdown while a Loc-RIB collector is still writing its bootstrap
  now queues the RFC 9069 reason-6 Loc-RIB Peer Down when that bootstrap
  already carries the Loc-RIB Peer Up, and the client writes it before BMP
  Termination.
