### Fixed

- The abort and the timeout of a confirmed config transaction no longer fail if
  the change edited or deleted an IPv6 link-local neighbor and its
  `interface` is missing by then. The rollback failed before, and the
  unconfirmed change stayed live until the interface was back and you repeated
  the abort. The neighbor is now restored as at startup: it waits, with a
  warning, and connects when the interface appears. A new change to a neighbor
  whose interface is missing is still refused. See
  [`[[neighbors]]`](../docs/reference/configuration.md#neighbors).
