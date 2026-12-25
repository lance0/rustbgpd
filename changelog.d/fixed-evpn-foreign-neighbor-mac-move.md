### Fixed

- A Type 5 route that is no longer announced does not send packets to the wrong
  EVPN VTEP when another program keeps its neighbor row and the Router MAC in that
  row goes to another VTEP. The MAC stays at the old VTEP until the route is gone,
  after a restart until the takeover time ends, or until the other program removes
  or changes its row. The routes of the new VTEP wait for that.
