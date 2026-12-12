### Fixed

- A session replaced after a crash now waits for the crashed session's held graceful-restart end before registering, so its routes stay retained instead of being dropped.
