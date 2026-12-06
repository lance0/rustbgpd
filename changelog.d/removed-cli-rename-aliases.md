### Removed

- `rbgp` no longer accepts four spellings that were kept after a rename: the
  hidden `--address` alias on `events` and its views, the hidden
  `--page-size` alias on `rib fib`, the EVPN peer views and the
  `rib vpn|labeled|rtc|bgpls` pages, the `neighbor <addr> softreset`
  subcommand, and the `--nexthop` alias on `rib add`. A removed spelling is
  a usage error (exit 64) whose tip names the replacement. Shell completions
  are regenerated.
