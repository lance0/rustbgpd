### Added

- Set `local_address` per IPv4 or IPv6 neighbor or group to choose the
  outgoing source and required inbound destination. Check `rbgp config diff`
  or `config effective`. A source change resets static peers. Dynamic members
  adopt the new address on reconnect. See [same-source
  edits](../docs/reference/reload-matrix.md#neighbors).
