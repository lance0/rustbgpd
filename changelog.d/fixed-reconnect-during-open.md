### Fixed

- A neighbor that vanished during the OPEN exchange without closing its TCP
  connection, for example after a power loss, can connect again at once. The
  daemon compared BGP identifiers although the neighbor had opened both
  connections, so with the higher router ID on our side it refused the new one
  with Cease 6/7 until the hold timer of the dead one ended: 4 minutes if that
  one had not sent its OPEN. The same wait applied for either router ID while
  the daemon was still trying to connect to the neighbor itself. Now a newer
  connection with a valid OPEN replaces an older one from the same neighbor
  that is not Established. It also replaces a connection that the daemon opened
  and on which the neighbor has not sent its OPEN for 5 seconds. A neighbor that
  returns sooner is refused as before if our router ID is the higher one, and
  succeeds with its first attempt after the 5 seconds. Other collisions between
  one connection from each side and an Established session are handled as
  before. If the neighbor vanished after its OPEN on a connection that the
  daemon opened and our router ID is the higher one, it is still refused until
  that connection's negotiated hold time ends.
