### Fixed

- BFD honors the full detection time set by the local receive interval
  and the peer's multiplier, even above 71 minutes. A shorter timeout
  could tear down BGP and withdraw routes early.
- BFD sends no control packets for a neighbor that starts administratively
  down, even in reply to a packet already queued on the socket. This
  includes an interface-only neighbor that learns or changes its address.
- A late BFD Final for the previous transmit interval no longer ends
  the next Poll sequence during a quick recovery. After a Final, BFD
  waits for a packet with Final clear before starting another Poll.
