### Fixed

- **A drained all-active Ethernet Segment no longer sends duplicate BUM
  frames to the CE.** While a segment was drained, or held off after a link
  returned, the daemon turned flooding back on for its port. The CE then
  received broadcast, unknown-unicast and multicast frames from the drained PE
  and from the new designated forwarder (DF). The port now stays suppressed
  until the segment is elected DF again, also if the daemon restarts while the
  link is down. `rbgp evpn es list` shows drained members as
  `role=nondf bum=suppress`. On a shared trunk, a VLAN that needs flooding
  can still prevent suppression.
