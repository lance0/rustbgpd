### Fixed

- A quick stop and start no longer reports the new connection attempt as
  failed when the previous connection's writer task exits late. The exit is
  discarded while a dial is in flight, so the session keeps its `Connect`
  state and `last_error`; it is logged at debug level. A writer exit that
  belongs to the current connection still ends the session, including an
  RFC 9687 send-hold expiry.
