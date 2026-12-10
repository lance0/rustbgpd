### Fixed

- A peer whose OPEN carries a structurally malformed ORF capability
  (RFC 5291 per-family blocks that end inside a header or overrun
  their ORF-Type/role count), or a non-empty value in a capability
  that is defined with a zero-length one (Route Refresh, Enhanced
  Route Refresh, Extended Messages, Link-Local Next Hop), now gets an
  OPEN Message Error / Unspecific NOTIFICATION instead of a session
  that silently ignores the capability. Previously the malformed ORF
  negotiated nothing, so the peer's later ORF ROUTE-REFRESH fell back
  to sending it the unfiltered table.
