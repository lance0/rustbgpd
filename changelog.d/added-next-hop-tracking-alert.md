### Added

- The shipped alert pack warns with `BgpNextHopTrackingDegraded` when
  `bgp_next_hop_tracking_degraded` stays 1 for a minute: the kernel read failed
  or its reader stopped, so selection falls back to ordinary ranking.
