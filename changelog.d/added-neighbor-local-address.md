### Added

- Set [`local_address`](../docs/reference/configuration.md) per IPv4 or IPv6
  neighbor or group to choose the outgoing source and require that inbound
  destination without changing `[global].listen_addresses`. Check `rbgp config
  diff` or `config effective`. API and reload changes reset static peers;
  dynamic members inherit on reconnect.
