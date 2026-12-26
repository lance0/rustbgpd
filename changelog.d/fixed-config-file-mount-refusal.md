### Fixed

- A config change on a daemon whose `config.toml` is mounted into the container
  as a single file is refused before any neighbor is touched. Such a file
  cannot be replaced, which used to surface only after sessions had been reset
  and restored. The error names the cause and the remedy: mount the directory
  that contains the file. See the
  [deployment guide](../docs/how-to/deployment.md).
