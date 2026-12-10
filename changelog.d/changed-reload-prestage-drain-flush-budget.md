### Changed

- While an export-policy reload pre-stages a destination or retires the old
  group table, the RIB applies queued UPDATEs and their route chunks back to
  back and yields once its flush budget is spent, as the ordinary receive
  path does, instead of yielding after every message or chunk. Reads are
  still served between units, and the bound on primary work between staging
  and retirement pages is unchanged. The effect on reload latency has not
  been measured yet.
