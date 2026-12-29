### Changed

- After a restart, a prefix with many Add-Path paths that cannot be sent to a
  client no longer holds up other routing work while rustbgpd checks them all.
  Only the v0.90.4 release checked them in one step.
- When a peer repeats its start-of-refresh marker (Begin-of-RIB-Refresh),
  rustbgpd now rechecks only what the peer announced since the last marker.
  After more than 1,024 announcements in a family, repeats included, it still
  reads the peer's whole table. Attribute cleanup at the end of a refresh now
  runs in pages for a split attribute table. Withdrawing a FlowSpec rule
  during enhanced refresh no longer scans every rule awaiting replay.
- With `[flowspec] validation = "rfc9117"`, rustbgpd can now look up individual
  rules instead of reading all received rules for a small UPDATE.
