### Documentation

- Correct the [v1 contract](../docs/reference/v1-stable-contract.md): injected
  paths are local to the process and must be restored after a restart, the
  advertised view is not a wire capture, and a minor 1.x release may correct a
  documented RFC deviation. Do not reuse a revision for a guarded FlowSpec
  key: the daemon forgets the revision on deletion, so a late guarded delete
  can remove a new admission at that revision.
