### Fixed

- The time of the restart marker now starts when the sessions close. It started
  earlier in the stop, before the EVPN withdrawals. If these took longer than a
  short `gr_restart_time`, the next start ignored the marker and did not set the
  Restart State bit, so neighbors could remove the routes they had kept.
