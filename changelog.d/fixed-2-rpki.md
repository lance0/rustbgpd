### Fixed

- When one RPKI cache transfer changes VRPs and ASPA records, routes are checked
  against both in one step. A change also reaches a neighbor whose session was
  busy; before, an invalid route could stay accepted until the next change.
- RTR uses TCP keepalives and drops expired data before the first query.
  A refused incremental update, No Data Available or a new session ID in
  Serial Notify triggers a full retry, even across reconnects.
- After a cache restart, only Unsupported Protocol Version forces v1 while
  v2 data is held. The fallback log names the error. Transport Failure
  (code 10) preserves data. Conflicting IDs and corrupt Prefix PDUs clear
  it. A withdrawal in a v2 full table gets code 0 and a version above 2
  after negotiation gets code 8. See
  [RTR behavior](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
- If an alert matches the log text of RPKI manager panics, also match
  `VRP manager observer panicked; keeping the applied state`.
  `bgp_rpki_task_restarts_total{task="vrp_manager"}` still counts them.
