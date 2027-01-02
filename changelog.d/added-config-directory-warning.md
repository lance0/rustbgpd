### Added

- The daemon warns at startup when it can write the directory of its config
  file but another user owns that directory or can write there too. Direct
  changes are still saved; a confirmed change (`rbgp config apply
  --confirm-id`) was and is refused there, which so far came as a surprise
  during the change. See [security](../docs/reference/security.md#config-directory).
