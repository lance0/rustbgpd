### Fixed

- `rbgp doctor` now checks both default BGP listeners and names the IP
  family with a port conflict. Over a Unix socket, doctor warns instead of
  probing loopback unless it can verify that it shares the daemon's network
  namespace. In a shared namespace, it skips a missing loopback address
  without warning on a single-stack host when the other family works.
