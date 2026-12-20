### Fixed

- `rbgp doctor` now follows the daemon-reported neighbor administrative state
  for every hold (operator disable, configured `admin_down`, and the
  max-prefix and session-crash latches). It uses retained session events only
  when the daemon reports no state this version knows. A reported hold is still
  shown when the session read is stale, without printing the placeholder
  session state. A link-down interface-only neighbor is promised to start when
  the link comes up only when the daemon reports `enabled`; an older daemon or
  an unknown state gets the neutral message. The same rule stops an old
  `peer_disabled` event from hiding GTSM advice for a neighbor the daemon
  reports enabled, and an unbound latched interface-only neighbor now redacts
  the session error included in its check. A held bound interface-only neighbor
  now has one session check instead of two.
