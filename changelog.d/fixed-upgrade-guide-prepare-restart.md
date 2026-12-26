### Fixed

- Added `rbgp prepare-restart` before stopping the daemon in the package
  upgrade guide ([deployment.md](../docs/how-to/deployment.md#upgrade)) so
  neighbors using plain RFC 4724 Graceful Restart keep routes across upgrades.
