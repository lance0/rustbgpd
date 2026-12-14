### Changed

- On large routing tables, rustbgpd processes other peers' updates while
  reclaiming memory after a feed disconnects or replaces many routes.
