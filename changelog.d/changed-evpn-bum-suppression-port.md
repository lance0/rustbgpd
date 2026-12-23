### Changed

- **An Ethernet Segment with an `interface` suppresses BUM frames on that port
  alone**, also while it is drained, so single-homed hosts on the bridge's
  other ports no longer lose broadcast, unknown-unicast and multicast frames.
