### Fixed

- `rbgp doctor` keeps earlier support bundles when the default name is
  taken. It adds a numeric suffix to the archive and its top-level directory.
  An explicit `--output` still overwrites the named file.
- `rbgp doctor` now warns about failed or unconfirmed kernel FIB operations
  since startup. A healthy result describes the running daemon, not the
  installed package.
