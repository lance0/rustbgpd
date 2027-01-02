### Fixed

- BMP Loc-RIB dumps no longer rescan the table every 256 rows, stall incoming
  routes or restart after 8,192 changes. This avoids `RIB update-group
  snapshot timed out` during config changes.
  **Operator-visible:** [Loc-RIB
  monitoring](../docs/reference/configuration.md#rfc-9069-loc-rib-monitoring)
  can interleave changes before End-of-RIB, including withdrawals for unseen
  routes. Rows no longer arrive in prefix order.
