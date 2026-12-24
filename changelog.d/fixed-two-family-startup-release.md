### Fixed

- Sending the first tables after a planned restart is faster while only one
  of IPv4 and IPv6 is ready. With separate IPv4 and IPv6 sessions, the time no
  longer grows with the square of the table size: the first session of the
  second family made every client of the first family record and sort each
  route it was sent. A client that negotiated both families gets the ready
  one in pages instead of in one long step.
