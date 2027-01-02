### Added

- **Linux alpha:** avoid [zebra cleanup](../docs/how-to/deployment.md#running-unicast-bgp-beside-frr-zebra)
  with `[[fib_tables]].protocol` (unused 5–255 except 197). Omitting
  `--protocol` resets it to 186. Check `rbgp fib-table list` or `rbgp rib fib`.
