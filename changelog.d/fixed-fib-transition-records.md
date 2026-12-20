### Fixed

- Tightened Linux unicast FIB transition-receipt recovery in `src/fib_runtime.rs`:
  - `load_owned_state` now schedules transitional withdrawal only for tables
    unique to one persisted generation (not tables shared across both
    generations, so an offline table removal after an earlier runtime edit
    drops ownership per ADR-0079 instead of actively withdrawing kernel rows)
    and drops empty retired tables from `transition_tables` and `tables_to_dump`.
  - A subsequent runtime table edit now preserves transition signatures for
    tables with unfinished withdrawals until their owned and in-flight rows
    settle.
  - Startup with an empty `[[fib_tables]]` list now runs a recovery-only drain
    when `fib-owned.json` contains an unfinished `N -> 0` runtime removal
    transition, while keeping offline last-table removals and empty-config
    startup behavior unchanged.
  - Legacy persisted transition signatures with `metric = 0` are dropped
    (preserving `fib-owned.json.stale`) instead of scheduled for withdrawal,
    avoiding wildcard IPv4 `RTM_DELROUTE` deletion across unrelated metrics.
