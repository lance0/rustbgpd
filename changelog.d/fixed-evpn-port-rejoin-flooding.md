### Fixed

- A non-DF Ethernet Segment port that quickly leaves its bridge and joins again
  no longer keeps flooding. Linux turns flooding on when a port joins a bridge,
  and the daemon did not notice, so the CE could receive broadcast,
  unknown-unicast and multicast frames twice. The daemon now turns flooding off
  again. This also reverses a manual `bridge link set ... flood on` on such a
  port.
