### Fixed

- Adding TCP-AO to an existing unauthenticated dynamic range no longer removes
  the range on SIGHUP. It keeps accepting connections as before until restart.
  A switch from TCP MD5 to TCP-AO, on the range or on addresses in it, requires
  a restart and rejects the reload without changing the running configuration.
