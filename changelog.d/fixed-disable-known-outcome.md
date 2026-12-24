### Fixed

- `rbgp neighbor <address> disable` no longer says the outcome is unknown
  when the daemon confirms it disabled the neighbor but the session has
  not yet taken the stop. The command still exits with an error.
