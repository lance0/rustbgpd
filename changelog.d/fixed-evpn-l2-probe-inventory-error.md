### Fixed

- Linux EVPN no longer withdraws owned forwarding entries when the link
  inventory for the L2 readiness probe cannot be read. A successful probe
  that finds the configured device missing still triggers cleanup.
