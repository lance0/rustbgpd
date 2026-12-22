### Fixed

- When a reload changes a policy dataset and resets an interface-only neighbor,
  the old session keeps the previous dataset contents until the reset. This
  prevents a route server from announcing a route that both configurations
  reject. Other clients still receive the dataset update live.
