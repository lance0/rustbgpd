### Fixed

- `rbgp config plan` and `config apply` now name the streamed storage folder
  and the operating-system cause when spooling fails (for example a full
  runtime-state directory), instead of reporting a length change.
- `rbgp doctor` now checks free space in the config file's folder with the
  runtime-state thresholds, adding `config_dir.disk` when the two folders are
  on different filesystems and one shared line when they are on the same one.
- Streamed config planning now retries runtime-state storage preparation after
  the directory is repaired, without requiring a daemon restart.
