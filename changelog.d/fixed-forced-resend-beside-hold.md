### Fixed

- After a planned restart, when one unicast address family is already released
  while the other still waits for End-of-RIB, forced outbound resends (such as
  `rbgp gshut`) for settled grouped clients without a kept sent-route record
  now run in pages of 1,024 routes instead of rebuilding and sending the whole
  table in one RIB turn per client. Clients with a kept sent-route record still
  take one step, and so can a resend during which the wait ends (see
  [known issues](../docs/reference/known-issues.md)).
