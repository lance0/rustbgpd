### Fixed

- A client could stay without a route after two dataset changes close together.
  The first change denied the route to a client outside an update group. If the
  client asked for a route refresh before rustbgpd had applied the change to it,
  the answer left the route out but rustbgpd still counted it as sent. When the
  second change permitted the route again, it was not sent. The answer now
  withdraws such routes. This affected every address family except FlowSpec.
