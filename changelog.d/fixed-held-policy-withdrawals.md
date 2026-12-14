### Fixed

- A client that changes or leaves an update group during a restart hold now
  receives the new export policy's route attributes. This includes moves caused
  by slow-peer isolation, a peer-specific policy or a conditional advertisement.
- During a restart hold, a client over its sent-route record budget no longer
  keeps routes denied by a new export policy. Updates that need more space,
  including new RTBH host routes and RTBH withdrawals mixed with announcements,
  can wait through the remaining selection window (default 120 seconds) and
  the paged sweep. Check `bgp_update_group_recovery_fallback_total` and
  `bgp_outbound_commit_refusals_total{reason="selection_gate"}`.
