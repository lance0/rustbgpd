### Fixed

- Reloading or rolling back export policy no longer resets the reported age of
  an unfinished outbound resync. The neighbor's dirty age and
  `bgp_rib_outbound_dirty_oldest_seconds` now include time spent waiting before
  the policy change.
