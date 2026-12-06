### Removed

- `rbgp` no longer accepts the `--peer`, `--asn` and `--peer-asn` flag
  aliases. Each flag now has one spelling: `--neighbor` selects a peer,
  `--remote-asn` sets the remote AS on `neighbor add` and
  `dynamic-neighbor add`, and `--neighbor-asn` names the peer AS on
  `diff snapshot from-mrt`. A removed spelling is a usage error (exit 64)
  whose tip names the replacement. Shell completions are regenerated. The
  standalone `scripts/ribsnap/` converters keep their own `--peer` and
  `--peer-asn` flags.
