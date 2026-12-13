### Fixed

- Reload rejects a config file that changes size or timestamps during the
  read. Finish saving the file before reloading, or replace it by rename.
- At startup, rustbgpd tries to preserve an unreadable or malformed FIB
  receipt as `fib-owned.json.stale` before writing a new receipt.
