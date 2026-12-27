### Fixed

- `rbgp doctor --pre-upgrade` reports a collection window, not a single
  snapshot. JSON adds `observation_started_at_unix_seconds`; the existing
  `observed_at_unix_seconds` marks the end. A transaction can start between
  checks. A detected panic report fails doctor (exit 2), even if it cannot
  go in the bundle. An unknown inventory alone warns (exit 0). The bundle's
  `sections.crashes` and `sections.session_events` describe partial evidence.
  Doctor reports EVPN isolation failures without the effective config and
  distinguishes past RPKI transfer refusals from current cache state.
- Doctor checks recent losses against the time it collected session data.
  It ignores state ages contradicted by newer transitions or ring eviction.
  A matching crash hold lasting at least two minutes still fails the check
  even if the replacement session never left Idle. Stale neighbor rows keep
  the installed session's lifetime message counts. The summary and TUI
  distinguish peers retained only for restart recovery.
- An empty continuation page no longer implies that the whole table has
  no matches. Specify the family only once for VPN, labeled and BGP-LS
  listings. `rbgp policy get` now prints AS path length, LOCAL_PREF and
  MED bounds that were already present in JSON.
