### Fixed

- Export-policy reloads under continuous route updates can now use the rest
  of their preparation time slice across table pages. This reduces the risk
  of a timeout that stalls route updates while the RIB rebuilds the table.
