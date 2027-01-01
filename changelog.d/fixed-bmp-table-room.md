### Fixed

- Keep a BMP collector connected when a message arrives during its Loc-RIB
  table. A collector that read more slowly than the daemon sent had a full
  queue, so the next Peer Up, Peer Down or route of another view closed the
  connection, and the table started again. A table now uses at most half of
  the queue.
