### Fixed
- A missing kernel reply to an EVPN route, neighbor or Router MAC change
  no longer stalls the reconciler. After two seconds the daemon checks the
  actual row before continuing L3 changes. L2 reconciliation and kernel
  notifications continue while L3 waits for evidence.
