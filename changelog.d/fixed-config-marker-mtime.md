### Fixed

- `rbgp doctor` now warns when an editor replaces the config with a different
  modification time just after the daemon publishes a write. The daemon no
  longer records the editor's timestamp as its own.
