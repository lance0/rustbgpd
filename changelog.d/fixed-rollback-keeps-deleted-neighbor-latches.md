### Fixed

- **Rolled-back neighbor removals keep max-prefix and crash latches**: when a
  reload or config transaction removes a latched neighbor and then rolls back,
  the neighbor comes back disabled with its original max-prefix restart
  countdown, crash history, and latched metrics instead of staying down with no restart.
