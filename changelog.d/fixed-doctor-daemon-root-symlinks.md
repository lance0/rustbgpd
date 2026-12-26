### Fixed

- `rbgp doctor` now follows an absolute symlink from the daemon's root
  directory when it checks the age of the config file and the credential
  files, or reads the local config. With the daemon in a container, it could
  inspect a file of the host, or report a missing one.
