### Changed

- `rbgp neighbor ADDRESS` help and hints for misplaced addresses or
  `--address` put the address before the action. Help for `add` and `delete`
  explains config rewrites. `neighbor add`, `neighbor disable` and `gshut`
  repeat connection options (paths only) in `next:` hints. `neighbor add`
  warns of missing eBGP RFC 8212 policy.
- `rbgp summary` adds `--state
  established|not-established|idle|connect|active|open-sent|open-confirm` and
  `--peer-group NAME`. `--wide` ends with `PfxRcd` (`-` unless Established)
  instead of repeating state. Text limits descriptions to 32 columns, JSON
  keeps them whole.
- Without `--neighbor`, `rbgp policy stats` lists evaluated chains and hit
  terms, then one `Not shown:` line. `--all` and JSON keep the full list.
- Neighbor detail separates max-prefix action and restart time. Empty rejected
  lists name the peer state. Long reasons no longer shift columns. Doctor
  skips RPKI and ASPA policy warnings without configured or connected eBGP
  peers or route-server clients. `rbgp config import` recognizes BIRD `define`
  for one ASN or IP address.
- Family flags share aliases (including `vpnv4` for `neighbor refresh-in` and
  snapshots). Errors list valid spellings.
