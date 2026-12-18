### Fixed

- A forced outbound resync requested while a selection hold defers one family
  no longer replays the other already-refreshed families again when the hold
  releases.
