### Fixed

- The daemon no longer refuses to start if it stopped while it undid a confirmed
  config transaction and had already written the running config, because the
  accepted config named a file that was gone. The next start now recognizes the
  config file that the undo wrote. It still refuses if a policy or dataset file
  changed or is gone since the transaction was applied: put the earlier file
  back and start again. **Operator-visible:** an older release cannot read a
  commit-confirm journal that records such an undo. Follow the upgrade note
  about going back to v0.89.1. See [commit-confirm
  recovery](../docs/reference/operations.md#config-diff-dry-run-reload).
