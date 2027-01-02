### Changed

- Help for the `rbgp neighbor ADDRESS` actions shows the address before the
  action, and the tips for a misplaced address and for `--address` point to
  that form. `add` and `delete` help say that the daemon rewrites the config
  file. The `next:` hints of `neighbor add`, `neighbor disable` and `gshut`
  repeat the connection options (paths only), and `neighbor add` warns when
  the new eBGP peer has no RFC 8212 policy.
- `rbgp summary` adds `--state established|not-established|idle|connect|active|open-sent|open-confirm`
  and `--peer-group NAME`. The `--wide` last column is now `PfxRcd` (`-` when
  not Established) instead of repeating the state, and long descriptions are
  cut to 32 columns in the table; JSON keeps the full description.
- Without `--neighbor`, `rbgp policy stats` text shows only chains with route
  evaluations and term rows with hits, then one `Not shown:` line; `--all`
  restores the full listing. JSON is unchanged. `rbgp config history` marks rollback-eligible
  rows `(can roll back)`.
- Address-family options use one parser and accepted-spelling list across
  commands (aliases such as `vpnv4` work in `neighbor refresh-in` and snapshot
  families); unknown names list the accepted spellings.
- `rbgp neighbor ADDRESS` shows the configured max-prefix action and the
  restart time on separate lines. An empty rejected-route list names the peer
  state, and a long reject reason no longer shifts the columns after it. The
  RPKI and ASPA advisories of `rbgp doctor` pass when no eBGP neighbor and no
  route-server client is configured or connected. `rbgp config import` no
  longer reports a BIRD `define` of one AS number or IP address as
  untranslated.
