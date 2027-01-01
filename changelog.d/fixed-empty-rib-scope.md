### Fixed

- `rbgp` rejects empty values instead of dropping snapshot guards, broadening
  route queries or replacing the whole policy chain. Omit `--ip` for MAC-only
  entries.
- Pair `--tls-cert` and `--tls-key` even across a subcommand. `-j` and
  `--json-lines` conflict there too. Put `--prefix` and `--longer` after `rib
  vpn` or `rib labeled`, on either side of `received` or `advertised`.
  Misplaced filters now get that hint, not an unfiltered command. `rbgp diff`
  validates prefixes and ASNs even outside `--neighbor`.
