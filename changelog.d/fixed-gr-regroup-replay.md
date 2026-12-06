### Fixed

- A peer that reconnects during graceful-restart selection deferral no longer
  misses received routes at release if its admission proof was refused and
  slow-peer isolation moved it out of its update group. This also applies if
  the peer rejoined the group before release.
