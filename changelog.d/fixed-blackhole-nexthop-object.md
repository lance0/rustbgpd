### Fixed

- RFC 7999 discards leave another program's route alone if it took the place
  of a discard and uses a blackhole nexthop object. The daemon took such a
  route for its own, and deleted it on withdrawal or shutdown.
