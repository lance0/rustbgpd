### Fixed

- SIGHUP can remove a gNMI dial-out target or switch it to new TLS files
  after the old files disappear. A reload that still uses a missing file
  fails during candidate validation and leaves the running targets intact.
