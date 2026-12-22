### Fixed

- An EVPN instance no longer stays `unknown` for up to a minute after a start.
  The dataplane worker could finish its first pass before the daemon listened
  for its reports. That report was lost, nothing was logged, and the next one
  came with the 60-second periodic pass. EVPN and IP-VRF status, managed
  netdev status, their metrics, and SVI MAC and Type 5 origination could all
  start late.
