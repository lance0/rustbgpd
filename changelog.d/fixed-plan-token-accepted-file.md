### Fixed

- A `runtime_snapshot_token` now covers an edit that is in the accepted config
  file but does not run yet. If SIGHUP accepted such an edit after
  `rbgp config plan`, `rbgp config apply` with the older token removed it from
  the file although the plan had not named it.
  **Operator-visible:** the apply is refused with `runtime config snapshot
  changed`; plan again. A comment or another spelling in the file changes no
  token.
- `rbgp config last-reload` keeps its list of edits that wait for a restart when
  a later SIGHUP is refused because a transaction waits for its confirmation.
