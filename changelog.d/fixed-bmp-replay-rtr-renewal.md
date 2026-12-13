### Fixed

- Reconnecting BMP collectors no longer receive a cached Peer Up for an
  aborted session whose Peer Down could not enter a full queue.
- Empty RTR serial updates renew the cache serial and expiry without copying
  or rebuilding the VRP and ASPA tables.
