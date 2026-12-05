### Fixed

- `ApplyConfigTransaction`, `RollbackConfigTransaction`,
  `AbortConfigTransaction` and gNMI `Set` now add the
  `rustbgpd-runtime-config-outcome: fully-compensated` trailer and message
  prefix when a transaction fails after a change a peer or the kernel could
  see and every such change was undone, as neighbor, peer-group and policy
  edits already did. Previously a static-neighbor delete that sent a Cease,
  then failed to publish and re-added the peer, returned a bare
  `FAILED_PRECONDITION`, which reads as safe to retry. A peer-group reshape or
  static-neighbor modify whose own session restore failed now fences as
  `known_divergence` instead of reporting a clean failure. See the
  [error taxonomy](../docs/reference/api.md#error-taxonomy).
- A config transaction that deletes a static neighbor and then rolls the
  delete back now restores the peer's graceful-shutdown (RFC 8326) state; the
  re-added peer previously came back without it.
