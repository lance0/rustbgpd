### Fixed

- If a session times out or drops its reply during an export-only cohort
  update, rollback now restores that member's prior export policy in the RIB
  as well as in the session before reporting the change fully compensated.
