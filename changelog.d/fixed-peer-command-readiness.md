### Fixed

- A busy BGP session no longer holds up readiness checks while the peer
  manager enables, disables or resets that peer, requests an inbound soft
  reset, or installs individual import and export policies. Session command
  deadlines are unchanged.
