### Fixed

- A neighbor disabled or enabled at runtime while a config transaction was
  applying now keeps that state when the transaction fails and is rolled
  back. Before, the rollback returned the neighbor to its state from before
  the transaction, so it could restart a session an operator had just
  stopped.
- `AddNeighbor` now installs the new neighbor's conditional advertisements
  before its session starts. Before, a busy RIB could delay them past session
  start, and the neighbor could receive routes the configuration withholds.
  **Operator-visible:** when the RIB cannot take them within 5 seconds, the
  add returns `FAILED_PRECONDITION` with nothing changed; retry it.
