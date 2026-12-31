### Fixed

- `rbgp doctor` skips named pipes when it discovers a local config file, so a
  pipe without a writer cannot stall that check. An explicit `--pre-upgrade`
  candidate can still be a pipe.
