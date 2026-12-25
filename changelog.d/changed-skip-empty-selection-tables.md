### Changed

- Best-path selection for L3VPN, EVPN, labeled unicast, and FlowSpec now
  skips neighbors whose received table holds no routes of that family instead
  of checking every connected neighbor on every key. On multi-family route
  reflectors where most clients advertise only unicast prefixes, this cuts
  selection work during route bursts and post-restart release without
  changing selected routes or memory use.
