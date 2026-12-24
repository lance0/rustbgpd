### Fixed

- After a planned restart, an injected blackhole or host route in the address
  family that still waits no longer makes new clients get the ready family in
  one long step. They get it in pages, and the injected route before the wait
  ends.
