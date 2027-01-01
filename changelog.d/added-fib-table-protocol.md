### Added

- Set `protocol` per `[[fib_tables]]` entry or use `rbgp fib-table set
  --protocol` to keep unicast routes separate from FRR zebra's `proto bgp`
  cleanup. The default remains 186. Choose an unused local number from 5
  through 255 except 197 (SRv6). `rbgp fib-table list` and `rbgp rib fib`
  show the number. This Linux dataplane feature remains alpha.
