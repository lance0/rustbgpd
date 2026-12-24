### Fixed

- The record that a route could not be sent to a client is now cleared with the
  route when a neighbor restarts or its restart timer ends. Before, it could
  stay after the RIB had deleted the route.
