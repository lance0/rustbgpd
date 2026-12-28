### Fixed

- `rbgp doctor` keeps the interface zone on link-local IPv6 probes and
  uses the IPv6 listener's port instead of skipping the BGP check when
  `listen_port = 0` assigns different IPv4 and IPv6 ports.
