### Fixed

- Apply a peer-group `md5_password` or `ttl_security` change on the SIGHUP
  sequential route instead of settling known-partial at `peer_group.change`
  with the listener already switched. If a later step fails, the reload now
  restores the prior listener inbound MD5/GTSM inventory before settling; a
  restore whose acknowledgement is lost fences as `known_divergence` rather
  than claiming a clean rejection.
