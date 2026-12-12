### Fixed

- `rbgp doctor --log-file` reads at most 4 MiB from the end of the log
  instead of the whole file, and non-UTF-8 bytes no longer make the logs
  section unavailable. When the window holds fewer than 1,000 lines, the
  section says so.
