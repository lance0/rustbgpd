### Changed

- **An Ethernet Segment with an `interface` suppresses BUM frames on that port
  alone.** A segment that is not the designated forwarder (DF) used to suppress
  every CE-facing port of its bridges, so single-homed hosts there lost
  broadcast, unknown-unicast and multicast frames. The rule also applies while
  the segment is drained. Without an `interface`, or if it is not itself a port
  of the bridge, the segment still covers every CE-facing port carrying
  the service. Set `interface` if other hosts share the bridge.
  The first pass after the upgrade
  turns flooding on again on the other ports, even if the older daemon was
  killed. Before changing `interface` to another port, disconnect the CE from
  the old one.
