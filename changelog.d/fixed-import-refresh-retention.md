### Fixed

- If a peer accepts an import policy change and disconnects before the change
  commits, commit withdraws the connection’s Graceful Restart routes when any
  required Route Refresh request still awaits dispatch. Rolling back the
  change leaves those routes in place.
