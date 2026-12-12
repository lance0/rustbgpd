### Fixed

- A stale neighbor row, shown when a session does not answer in time or has
  just crashed, now reports the neighbor's lifetime flap, UPDATE,
  NOTIFICATION, OTC-blocked and import-policy counters instead of 0.
  `rbgp neighbor`, the TUI, gRPC and gNMI no longer see these counters drop
  and jump back. Total message counts on a stale row still read 0.
  **Operator-visible:** `rbgp doctor` now also reports
  `peer.<address>.flaps` for a stale neighbor that has flapped repeatedly, as
  it does for a responding one. The check is a warning, or a failure that
  changes the exit code when the session was lost recently.
- `rbgp neighbor <address>` and the TUI peer detail now explain a
  retention-only row's missing negotiation and posture as
  `unavailable (retention-only row: no session)` and
  `none (retention-only row: no configuration)`, rather than suggesting that
  the daemon is too old to expose them.
