### Fixed

- **A dynamic neighbor that lost its connection and came back with graceful
  restart could keep an old route in use after rustbgpd refused the new
  version of it.** The new version can be refused by a prefix limit with
  `max_prefix_action = "block"`, by import policy, because our own AS is in the
  path, or for another reason. The old version now goes at once, as it does for
  a configured neighbor. Before, it stayed until the neighbor's End-of-RIB.
