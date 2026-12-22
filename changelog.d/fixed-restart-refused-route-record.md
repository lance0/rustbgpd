### Fixed

- When a neighbor restarted, or its restart timer ended, and the RIB deleted
  some of its routes, it could keep a record that a client had refused one of
  them. The record now goes with the route.
