### Fixed

- An EVPN session that the daemon resets by itself because recovery memory
  ran out now waits longer after each reset, like other sessions that end
  with a NOTIFICATION. Before, it reconnected after the shortest wait every
  time. `rbgp neighbor reset` still clears the wait.
