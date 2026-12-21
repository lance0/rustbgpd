### Fixed

- Static neighbors awaiting replacement or removal during reload keep their
  old policy datasets until disconnect. A retiring route-server client could
  otherwise receive a route that both configurations denied.
