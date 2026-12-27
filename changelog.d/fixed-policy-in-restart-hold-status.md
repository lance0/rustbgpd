### Fixed

- A client in an update group now counts as a pending outbound resync when its
  export policy changes while the restart window holds a family of which it was
  already sent routes. Before, `rbgp config last-reload` reported `converged`,
  `rbgp neighbor` no pending resync and `bgp_rib_outbound_dirty_peers` 0, while
  the client kept routes that the new policy denies until the hold ended.
