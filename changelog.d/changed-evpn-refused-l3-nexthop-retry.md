### Changed

- Linux EVPN retries an L3 nexthop-group write that the kernel refuses once
  per periodic kernel check (every 60 seconds) instead of up to every few
  seconds per router MAC. Each of those retries read the whole kernel state
  again, so many refused router MACs kept the daemon busy.
