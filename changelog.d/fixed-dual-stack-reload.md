### Fixed

- During an export-policy reload or rollback, the RIB can now process
  incoming routes while it builds a large destination table for a group
  that sends both IPv4 and IPv6 unicast. Batches that mix IPv4-only and
  dual-stack groups still build their tables in one turn.
