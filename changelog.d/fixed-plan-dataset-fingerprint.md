### Fixed

- `rbgp config plan` no longer reports an update-group split or local
  resync just because neighbors using the same export policy joined on
  opposite sides of a dataset refresh or refresh error.
