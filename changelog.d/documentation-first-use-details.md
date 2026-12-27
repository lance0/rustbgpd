### Documentation

- The [route-server recipe](../docs/cookbook/route-server.md) says that routes
  are `not_found` until the first RPKI table arrives, how to check for it, and
  what to do at a start. It also says that a neighbor's policy chain replaces
  the global one.
- The [route-reflector recipe](../docs/cookbook/route-reflector.md) separates
  the listening port from the port that the daemon dials.
