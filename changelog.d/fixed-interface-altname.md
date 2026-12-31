### Fixed

- Interface-only neighbors configured with a Linux alternative name now
  discover peers and follow carrier loss and interface changes. The daemon
  and `rbgp doctor` check IPv6 prerequisites on the underlying interface.
