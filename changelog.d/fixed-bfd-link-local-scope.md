### Fixed
- Strict BFD neighbors no longer accept or initiate IPv6 link-local BGP
  connections on a new interface index using permission from the old one.
  When the link monitor identifies another interface at the old index, BFD
  stops sending there and waits for the configured interface to return.
