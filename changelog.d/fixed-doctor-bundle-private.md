### Fixed

- `rbgp doctor` writes its support bundle with mode `0600` and stores the
  files inside it as `0600`. The bundle carries the effective config, peer
  state and optional log lines; it used to follow the process umask, usually
  `0644`, also when it fell back to the shared temporary directory. An
  existing regular file named by `--output` is replaced by a fresh `0600`
  file, leaving the old file readable to anyone who already had it open;
  a failed write leaves the old file. A symlink is followed as before,
  narrowing its target to `0600` when regular; a non-regular file such as
  `/dev/null` keeps its mode.
