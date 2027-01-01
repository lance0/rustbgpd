### Fixed

- `rbgp` rejects empty guards, selectors and chain names. Omit `--ip` for
  MAC-only entries. TLS pairing and JSON conflicts apply across subcommands.
  Put `--prefix` and `--longer` after `rib vpn` or `rib labeled`. `rbgp diff`
  validates prefixes and ASNs beyond `--neighbor`.
