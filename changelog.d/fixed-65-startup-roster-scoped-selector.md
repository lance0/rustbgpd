### Fixed

- Scoped startup reads and dry runs return retryable `UNAVAILABLE` for missing
  peers. `GetNeighborState` rejects `compare_interface` alone. Link-local
  selectors accept `:` aliases and `%` alternative names.
