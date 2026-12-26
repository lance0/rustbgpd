### Fixed

- `rbgp doctor` no longer reports an edited config file after the daemon started
  within a confirmation window and put the previous file back. It took the
  daemon's own write for an edit by somebody else.
