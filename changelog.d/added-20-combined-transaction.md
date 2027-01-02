### Added

- [One
  transaction](../docs/reference/reload-matrix.md#neighbors-groups-and-policy-in-one-transaction)
  can change neighbors, peer groups, neighbor sets and policies together,
  including a peer's own chain. Previously plans refused `mixed transaction
  families`. Policy-only changes keep sessions. History rollback can delete
  peers with their groups and policies. All edits apply or none do. One
  confirmation covers all. Abort or expiry removes all additions. If undo
  cannot restore every peer, the daemon exits 70 and restores the old config
  on startup.
