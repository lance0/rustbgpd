### Removed

- Two superseded receive-only proto members are reserved.
  `CONFIG_HISTORY_PROVENANCE_STATUS_LEGACY_TOML_ONLY` (value 2), not
  emitted since v0.65, is gone; `rbgp config history` renders a value 2
  from an older daemon as `unknown`.
  `ConditionalAdvertisementStatus.attached_peers` (field 11), superseded by
  `attached_neighbors` since v0.80, is no longer sent, and
  `rbgp policy conditional-advertisements --json` drops its
  `attached_peers` key. Human output no longer falls back to bare addresses
  for daemons older than v0.80.
