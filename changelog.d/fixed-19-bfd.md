### Fixed

- BFD waits the full local receive interval times the peer multiplier, even
  past 71 minutes, avoiding early BGP teardown and withdrawals.
- Administratively down peers send no BFD at startup, even for queued packets
  or interface-only peers learning or changing addresses.
- Below two seconds round trip, late Finals for the prior interval no longer
  end the next Poll on quick recovery. Periodic sends continue until the next
  sequence starts.
