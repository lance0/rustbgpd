### Fixed

- When many peers answer Route Refresh at once, a small UPDATE waiting
  behind their replies can now proceed as soon as its own session frees
  a place. Previously it could keep the session from reading further
  updates until all earlier requests for shared capacity had been served.
