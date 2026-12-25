### Fixed

- A Type 5 route that is no longer announced does not send packets to the wrong
  EVPN VTEP when another program keeps its neighbor row and the Router MAC in that
  row goes to another single destination. The MAC stays at the old VTEP until the
  route is gone, or until the other program removes or changes its row. After a
  restart this can last as long as the takeover time (500 s by default). The
  routes of the new VTEP wait for that.
