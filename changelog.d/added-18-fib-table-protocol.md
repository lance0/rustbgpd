### Added

- **Linux alpha:** avoid [FRR zebra
  cleanup](../docs/how-to/deployment.md#running-unicast-bgp-beside-frr-zebra)
  of `proto bgp` with `[[fib_tables]].protocol` (unused 5–255 except SRv6's
  197). Omitting `--protocol` on `rbgp fib-table set` resets it to 186. Check
  `rbgp fib-table list` or `rbgp rib fib`.
