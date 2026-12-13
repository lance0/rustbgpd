### Fixed

- Startup, reload and `--check` reject a config file whose size or
  modification time changes during the read. Finish saving the file first, or
  replace it by rename.
- At startup, rustbgpd tries to preserve an unreadable or malformed FIB
  receipt as `fib-owned.json.stale` before writing a new receipt.
