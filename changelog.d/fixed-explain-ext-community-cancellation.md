### Fixed

- Statement-level policy explain no longer prints a duplicate removal or
  addition line when a later chain member cancels an earlier Route Target or
  Route Origin staged in a different extended-community wire encoding (for
  example, 2-octet vs 4-octet AS encoding of the same `RT:` or `RO:`).
