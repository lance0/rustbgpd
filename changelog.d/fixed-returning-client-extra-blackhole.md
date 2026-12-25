### Fixed

- After a planned restart, a graceful-restart client that reconnected while
  route selection was on hold could lose a learned route until the hold ended.
  This happened if an injected blackhole for the same prefix had been sent to
  other clients with the same export policy but not to this one, because it
  connected later or a route-server control community hid the blackhole from
  it. The RIB now uses the record of what it sent to that client.
