### Fixed

- A late BFD Final for the previous transmit interval no longer ends
  the next Poll sequence during a quick recovery. After a Final, BFD
  waits for a packet with Final clear before starting another Poll.
