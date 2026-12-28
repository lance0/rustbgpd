### Fixed

- `rs-config-render ixp-manager-lifecycle` now says to remove the host fence
  together with a damaged journal. Before, the message named only the journal,
  and the next run then stopped at the fence. The
  [manual-recovery runbook](../docs/cookbook/activation-manual-recovery.md)
  already described both files.
