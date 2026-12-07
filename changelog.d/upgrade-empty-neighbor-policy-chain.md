### Upgrade notes

- API clients that send `SetNeighborImportChain` or `SetNeighborExportChain`
  with an empty `policy_names` now get `INVALID_ARGUMENT`. To remove a
  neighbor's chain, call `ClearNeighborImportChain` or
  `ClearNeighborExportChain`; that keeps the neighbor's inline policy.
