### Changed

- When a neighbor with many routes goes away, the RIB forgets which of them
  each client was refused as it withdraws them. Before, the last step read
  every refused route of every client in one turn, also those that stay.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
