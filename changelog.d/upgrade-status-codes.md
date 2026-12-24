### Upgrade notes

- Check scripts that act on gRPC status codes or on the exit code of
  `rustbgpd --diff`:
  - `DisableNeighbor` returns `DEADLINE_EXCEEDED` instead of `INTERNAL` when
    the session is too busy to take the stop. If the error carries the metadata
    `rustbgpd-neighbor-outcome: disabled`, the neighbor is disabled and its
    session ends when it takes the stop. Without it the outcome is unknown:
    check `GetNeighborState`.
  - `AddNeighbor` returns `FAILED_PRECONDITION` when the RIB is too busy to
    accept the request for the new neighbor's conditional advertisements
    within 5 seconds. Nothing changed; retry. A request that the RIB has
    accepted can take longer, and the call waits for it.
  - `SetFibTable` and `DeleteFibTable` return `FAILED_PRECONDITION` while
    `[[fib_tables]]` changes in the accepted config file are not running. Send
    SIGHUP again, or restart rustbgpd if it still cannot apply them.
  - `rustbgpd --diff` and `rbgp config diff` exit 0 instead of 1 when the new
    file only writes out an omitted `config_epoch` and
    `[global].ebgp_requires_policy` with their effective values. The JSON of
    `rustbgpd --json --diff` then reports `has_actionable_changes` and
    `has_any_changes` as `false`.
