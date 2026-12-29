### Fixed

- When one RPKI cache transfer changes VRPs and ASPA records, routes are checked
  against both in one step. A change also reaches a neighbor whose session was
  busy; before, an invalid route could stay accepted until the next change.
- After a refused incremental update, the daemon asks the cache for a full table
  instead of repeating the same request until its data expires.
- A restart of an RTR v2 cache no longer costs you its ASPA records for an hour,
  and a Transport Failure error (code 10) no longer clears its data. Conflicting
  session IDs now do. See
  [RTR behavior](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
- If an alert matches the log text of RPKI manager panics, also match
  `VRP manager observer panicked; keeping the applied state`.
  `bgp_rpki_task_restarts_total{task="vrp_manager"}` still counts them.
