### Changed

- While an export-policy reload pre-stages a destination or retires the old
  group table, the RIB applies queued UPDATEs and their route chunks back to
  back and yields once its flush budget is spent, instead of yielding after
  every message or chunk. The budget is the one the ordinary receive path
  uses, but chunks are spaced more loosely: that path still yields after
  every route chunk, while this one runs chunks back to back within the
  budget. Reads are still served between units, and the bound on primary
  work between staging and retirement pages is unchanged. The effect on
  reload latency has not been measured yet.
