### Fixed

- A dynamic neighbor that reconnects as rollback restores its range now
  receives its saved drain, route refresh and export retry on that first
  connection, even if a narrower range accepted a connection during the trial.
