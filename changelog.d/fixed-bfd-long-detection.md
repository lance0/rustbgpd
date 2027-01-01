### Fixed

- BFD honors the full detection time set by the local receive interval
  and the peer's multiplier, even above 71 minutes. A shorter timeout
  could tear down BGP and withdraw routes early.
