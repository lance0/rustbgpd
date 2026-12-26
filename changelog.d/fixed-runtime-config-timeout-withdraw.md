### Fixed

- Withdraw timed-out live neighbor setting updates (`UpdateRuntimeConfig`) and
  `SendRouteRefresh` session commands via `CommandTicket` so a busy session
  cannot apply a stale setting change or emit a late ROUTE-REFRESH after the
  caller already timed out.
  **Operator-visible:** a timed-out hot reload of live neighbor settings such
  as `remove_private_as` or prefix limits now guarantees the session kept its
  prior settings, avoids silent export-profile drift without a refresh, and
  lets knob-only peer-group edits reject or roll back cleanly instead of
  fencing as ambiguous.
