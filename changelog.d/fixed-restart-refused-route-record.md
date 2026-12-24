### Fixed

- When a neighbor restarted, or its restart timer ended, and the RIB deleted
  some of its routes, the RIB could keep a record that one of them could not be
  exported to a client. The record now goes with the route.
