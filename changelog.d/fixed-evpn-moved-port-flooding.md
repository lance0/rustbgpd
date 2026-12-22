### Fixed

- rustbgpd no longer unblocks a port that has left its bridge. If an Ethernet
  Segment port with suppressed flooding moved to a bridge that the daemon does
  not manage, and another program had turned flooding off there, the daemon
  turned it on again. In the same way, it could set a port of a single-active
  segment to forwarding if the port moved just before its segment was removed
  or the daemon stopped. It now restores a port, also at a clean stop, only
  while the port is still in the bridge where the daemon blocked it. A bridge
  that is deleted and created again under the same name counts as another
  bridge.
- If Linux refuses for good to block a port, rustbgpd now tries again about
  once a minute. Before, a port could leave and rejoin its bridge without the daemon
  seeing it. Linux would then have accepted the block, but the daemon never
  tried, and a router that is not the designated forwarder kept sending to the
  segment.
