### Fixed

- **A neighbor that came back with graceful restart could keep an old route in
  use after rustbgpd refused the new version of it.** This affected dynamic
  neighbors, and a configured neighbor whose new session crashed while it came
  up or just after. The new version can be refused by a prefix limit with
  `max_prefix_action = "block"`, by import policy, because our own AS is in
  the path, or for another reason. After a crash it also happened when an
  operator disabled the neighbor, BFD failed, the link went down, or repeated
  crashes had latched the neighbor disabled. The old version now goes at once.
  Before, it stayed until the neighbor's End-of-RIB.
