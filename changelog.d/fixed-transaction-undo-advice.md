### Fixed

- Transaction plans no longer report a sequential reload reset for a neighbor
  that keeps its settings. If an abort or timeout restores the configuration
  but cannot durably remove the journal locator, `rbgp config status` now
  says recovery is required instead of suggesting another mutation.
