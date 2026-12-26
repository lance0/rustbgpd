### Fixed

- A repeated begin-of-refresh marker (RFC 7313) from a peer no longer reads the
  whole table received from it. Only the routes that it sent since the last
  marker are marked for removal again; after more than 1,024 of them, the table
  is still read. A withdrawn FlowSpec rule no longer reads every rule that an
  open refresh still waits for.
