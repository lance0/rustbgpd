### Changed

- After a restart, a prefix with many Add-Path paths that cannot be sent to a
  client no longer holds up other routing work while rustbgpd checks them all.
  Only v0.90.4 checked them in one step.
- When a peer repeats its start-of-refresh marker (Begin-of-RIB-Refresh),
  rustbgpd now rechecks only what the peer announced since the last marker.
  After more than 1,024 announcements in a family, repeats included, it still
  reads the peer's whole table. Attribute cleanup at the end of a refresh now
  runs in pages.
- With `[flowspec] validation = "rfc9117"`, an UPDATE with a few FlowSpec rules
  now looks up each rule when that costs less than reading all received rules.
  A withdrawn rule no longer makes rustbgpd read every rule that an open
  refresh waits for.
