### Added

- Set `protocol` per `[[fib_tables]]` entry or use `rbgp fib-table set
  --protocol` to avoid [FRR zebra's `proto bgp`
  cleanup](../docs/how-to/deployment.md#running-unicast-bgp-beside-frr-zebra).
  Choose an unused number from 5 through 255 except 197 (SRv6). The default
  remains 186; omitting `--protocol` on `rbgp fib-table set` resets the table
  to 186. `rbgp fib-table list` and `rbgp rib fib` show the number. Linux
  forwarding remains alpha.
