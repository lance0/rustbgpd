### Fixed

- A restarting Graceful Restart helper in an update group could keep a deleted
  blackhole route until End-of-RIB when the new session did not re-advertise
  that route because of an outbound prefix limit, route-server control
  community, or message-size rejection. The route is now withdrawn immediately
  during the hold.
