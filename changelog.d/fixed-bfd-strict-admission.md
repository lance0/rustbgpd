### Fixed

- Strict BFD blocks new BGP connections again when the peer ends its
  administrative shutdown and BFD enters `Init`. An established session
  stays up, but cannot reconnect until BFD permits it. A handshake timeout
  still ends the session even if BFD has already started another handshake.
