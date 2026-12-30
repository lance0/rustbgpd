### Fixed

- `rbgp doctor` now checks both default BGP listeners and names the IP
  family with a port conflict. On a single-stack host, it skips the missing
  loopback address without warning when the other family works.
