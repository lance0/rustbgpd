### Fixed

- `rbgp doctor` now uses the daemon-reported `admin_state` for operator,
  config and latch holds, falling back to session history only for an older
  daemon that reports `UNSPECIFIED`. An unbound interface-only neighbor that
  is held down no longer says the session starts when the link comes up.
  **Operator-visible:** route-flap dampening exhausting its capacity now
  reports `dampening_capacity_latched` (JSON) instead of `operator_disabled`,
  with the capacity reason in `last_error`; human output shows `Idle (DampCap)`
  and the doctor reports a latch warning or failure rather than OK.
