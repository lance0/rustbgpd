### Fixed

- The daemon no longer refuses to start if it stopped while it undid a
  confirmed config transaction and had already written the running config,
  because a file that the accepted config named was gone. The next start now
  recognizes the config file that the undo wrote. **Operator-visible:** a
  release before this one refuses a commit-confirm journal that records such an
  undo, so start this release once before a downgrade. See
  [commit-confirm recovery](../docs/reference/operations.md#config-diff-dry-run-reload).
