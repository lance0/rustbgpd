### Added

- `local_address` on IPv4/IPv6 peers or groups selects the source and required inbound
  destination. Check `rbgp config diff` or `config effective`.
  [Changes](../docs/reference/reload-matrix.md#neighbors) reset
  static peers and apply to dynamic peers on reconnect.
