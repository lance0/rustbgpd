### Fixed

- After a restart, a reflector can spend seconds looking up the same routes
  for every client that connected before the feeds returned. It now shares
  those lookups across clients receiving the same unicast page. The wait for
  End-of-RIB has not changed.
