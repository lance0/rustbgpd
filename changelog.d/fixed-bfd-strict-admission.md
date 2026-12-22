### Fixed

- Strict BFD could allow a new connection or keep retrying after BFD stopped
  permitting the session, depending on how the peer reported shutdown, and a
  BFD hold that stopped a reconnect could also withdraw the previous
  session's retained graceful-restart routes. Strict BFD now blocks new BGP
  connections and cancels an unfinished handshake whenever BFD is not
  permitting the session, including after the peer ends its administrative
  shutdown and enters `Init` or sends a fresh `Down` report. An established
  session stays up, but cannot reconnect until BFD permits it; a handshake
  timeout still ends the session even if BFD has already started another
  handshake. When a BFD hold stops a reconnect, routes retained from the
  previous graceful-restart session stay until BFD goes Down or the original
  GR/LLGR timer expires instead of being withdrawn with the unfinished
  handshake.
