### Fixed

- A static neighbor whose session task crashes while a rejected import
  policy change is being rolled back no longer makes the rollback's outcome
  unclear, which could stop the daemon. The session is now replaced right
  after the rollback, on the prior policy.
