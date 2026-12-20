### Fixed

- Narrowing `[[fib_tables]].families` during a runtime table edit or reload no
  longer hides still-owned routes in the removed family from kernel dumps or
  from the orphan check: `tables_to_dump` now unions families across
  configured tables, transition tables, and owned/in-flight routes, and
  `OwnedReplaceTables` validates family membership before accepting a table
  change.
  **Operator-visible:** foreign BGP routes that replaced a daemon-owned route
  in a removed family are now preserved as drifted (`Forget`) instead of
  deleted, and a failed out-of-family withdrawal now reports
  `CompensationAmbiguous` and reverts the table change instead of accepting it
  and stranding the route on shutdown.
