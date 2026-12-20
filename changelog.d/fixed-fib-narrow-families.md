### Fixed

- Narrowing `[[fib_tables]].families` during a runtime table edit or reload no
  longer hides still-owned routes in the removed family from kernel dumps or
  from the orphan check, and concurrent peer-group churn no longer restores
  out-of-family owned rows into intent: `tables_to_dump` now unions families
  across configured tables, transition tables, and owned/in-flight routes, and
  `OwnedReplaceTables` validates family membership before accepting a table
  change.
  **Operator-visible:** foreign BGP routes observed in the kernel dump after
  replacing a daemon-owned route in a removed family are now preserved as
  drifted (`Forget`) instead of deleted; a failed out-of-family withdrawal now
  returns `CompensationAmbiguous`, reverts the actor's active table set, and
  trips the SIGHUP known-divergence reload fence (recover by resolving the
  kernel withdrawal failure and restarting the daemon) instead of silently
  accepting the edit and stranding the route on shutdown.
