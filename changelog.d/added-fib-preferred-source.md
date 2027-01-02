### Added

- **Alpha:** `preferred_sources` in `[[fib_tables]]` sets the source address
  (`src` in `ip route`) of installed routes, one per address family. It applies
  to connections that the router itself opens. While the address is not on the host,
  the routes stay out and `rbgp rib fib` shows `preferred_source_missing`.
  [Preferred source address](../docs/reference/configuration.md#preferred-source-address).
