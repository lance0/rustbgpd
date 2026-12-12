### Fixed

- A client that connected while route selection was on hold could miss most
  of its routes after the hold, while its advertised count looked complete.
  This needed the daemon's record of what the client had to be refused, for
  example at its 64 MiB limit, in the very last step of the release. The
  client now gets a full resync before End-of-RIB.
