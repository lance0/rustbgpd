### Fixed

- `PolicyService.DeletePolicy`, `PolicyService.DeleteNeighborSet`, and
  `PeerGroupService.DeletePeerGroup` now run a shared existence and reference
  pre-check against the snapshot before staging or applying the deletion event.
  Deleting an absent name now returns `NOT_FOUND` instead of `OK` with an empty
  commit, and deleting an in-use policy (including policies referenced by
  peer-group chains), neighbor set, or peer group (referenced by a neighbor,
  dynamic range, neighbor set, or FIB table allow list) now returns
  `FAILED_PRECONDITION` naming the blocking references instead of `NOT_FOUND`
  or `INVALID_ARGUMENT` from structural validation. Rejected deletes leave no
  persisted file write, snapshot advance, or policy event, and reference lists
  longer than 16 entries summarize the omitted count (`", and N more"`)
  ([API reference](../docs/reference/api.md#policyservice)).
