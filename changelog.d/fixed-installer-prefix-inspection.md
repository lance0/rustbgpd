### Fixed

- `install.sh --prefix` now stops if it cannot check whether the directory
  is empty. A missing `find` could let the installer overwrite an existing
  installation.
