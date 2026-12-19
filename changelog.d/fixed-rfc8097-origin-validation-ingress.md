### Fixed

- Drop RFC 8097 Origin Validation State Extended Communities from routes
  received from external BGP peers before import policy and RIB insertion.
  Unrelated extended communities remain; iBGP peers and route-server clients
  preserve the state, and `accept_origin_validation_state = true` retains it
  from an explicitly trusted adjacent external AS.
