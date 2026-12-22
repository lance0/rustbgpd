### Fixed

- rustbgpd no longer turns flooding on for a port that has left its bridge. If
  an Ethernet Segment port with suppressed flooding moved to a bridge that the
  daemon does not manage, and another program had turned flooding off there,
  the daemon turned it on again. It now restores a port, also at a clean stop,
  only while the port is still in the bridge where the daemon suppressed it.
  A bridge that is deleted and created again under the same name counts as
  another bridge.
