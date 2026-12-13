### Fixed

- A restarting `[[dynamic_neighbors]]` member with Graceful Restart now
  replaces its Established session as soon as it reconnects (RFC 4724 §4.2),
  as a static neighbor does, instead of waiting for the old session's hold
  timer. This applies while its range still admits it with the settings it
  already runs. If the new connection fails before it establishes, the member
  keeps its stale routes under the original restart timer.
- An idle dynamic neighbor kept for Graceful Restart is now removed when its
  stale routes are the last thing to expire. Before, when the peer's restart
  or long-lived stale time outlasted the time the peer could hold our routes,
  the neighbor kept its `dynamic_neighbor_limit` slot and its metrics until it
  reconnected.
