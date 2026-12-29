### Fixed

- BFD now measures shorter transmit intervals from the last successful
  send, reports state changes between periodic packets when allowed, and
  polls when returning to the slow rate.
- BFD packets now request DSCP CS6 (network control) over IPv4 and IPv6.
