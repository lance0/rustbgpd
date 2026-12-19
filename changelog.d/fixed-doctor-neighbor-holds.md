### Fixed

- `rbgp doctor` now follows the daemon-reported neighbor administrative state
  for every hold (operator disable, configured `admin_down`, and the
  max-prefix and session-crash latches). It uses retained session events only
  when an older daemon does not report the state. The same rule stops an old
  `peer_disabled` event from hiding GTSM advice for a neighbor the daemon
  reports enabled, and an unbound interface-only neighbor held down no longer
  reports that its session starts when the link comes up. A held bound
  interface-only neighbor now has one session check instead of two.
