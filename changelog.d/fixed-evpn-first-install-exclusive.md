### Fixed

- A first EVPN Type 5 route install no longer replaces a route that another
  program already holds. The exclusive-create conflict is looked up with the
  route's metric and TOS, at most one unanswered conflict lookup per pass, and
  a route at another metric or TOS is left in place. Own routes and ordinary
  updates keep the existing replace behavior.
