### Added

- A startup warning flags a [config directory](../docs/reference/security.md#config-directory)
  writable by the daemon but shared or owned by another user. Direct saves
  work there, confirmed changes do not.
