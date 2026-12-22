### Fixed

- A neighbor disabled or enabled at runtime, or whose graceful-shutdown drain
  was ended, while a config transaction was applying now keeps that state when
  the transaction fails and is rolled back. Before, the rollback returned the
  neighbor to its state from before the transaction, so it could restart a
  session an operator had just stopped, or drain the neighbor again.
- `AddNeighbor` now installs the new neighbor's conditional advertisements
  before its session starts. Before, a busy RIB could delay them past session
  start, and the neighbor could receive routes the configuration withholds.
  **Operator-visible:** when the RIB cannot take them within 5 seconds, the
  add returns `FAILED_PRECONDITION` with nothing changed; retry it.
- A `[[dynamic_neighbors]]` member accepted at the address of a neighbor that
  was just deleted, or whose add failed, no longer keeps that neighbor's
  conditional advertisements. Before, the member's routes could stay withheld
  until it reconnected.
