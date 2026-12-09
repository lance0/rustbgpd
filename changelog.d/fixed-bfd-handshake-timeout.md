### Fixed

- A BFD handshake that times out before reaching Up no longer tears down a non-strict BGP session. Losing a BFD session that was Up still stops BGP.
