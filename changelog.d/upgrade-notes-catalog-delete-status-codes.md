### Upgrade notes

- **Catalog delete status codes changed on the v1-stable gRPC surface:**
  `PolicyService.DeletePolicy`, `PolicyService.DeleteNeighborSet`, and
  `PeerGroupService.DeletePeerGroup` now return `NOT_FOUND` when the named
  object does not exist (previously `OK`) and `FAILED_PRECONDITION` listing the
  blocking references when the object is still in use (previously `NOT_FOUND`
  or `INVALID_ARGUMENT`, including without config persistence for a policy
  referenced only by a peer-group chain). Likewise, `rbgp policy delete`,
  `rbgp neighbor-set delete`, and `rbgp peer-group delete` now exit `1` with
  `not found:` for absent names and `precondition failed:` for in-use objects.
  Declarative clients and retry loops should treat `NOT_FOUND` on a delete
  retry as already converged and treat `FAILED_PRECONDITION` as still attached
  ([Error taxonomy](../docs/reference/api.md#error-taxonomy)). After a reload
  that ended `known_partial` or an edit waiting for a restart, the config file
  and the running daemon can disagree, so reload or restart first before
  treating `NOT_FOUND` as converged.
