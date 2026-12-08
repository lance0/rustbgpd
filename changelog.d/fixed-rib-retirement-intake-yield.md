### Fixed

- While a route-server export-policy reload retires its old source table, RIB
  intake no longer yields to the executor after every queued UPDATE. Queued
  UPDATEs now share an actor poll up to the flush poll budget, as on the
  ordinary receive path. With hundreds of members starting outbound delivery
  together, a yield per message waited behind every runnable session task,
  so an unrelated peer's UPDATE could wait seconds behind a queue of small
  route-refresh replies.
