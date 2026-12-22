### Fixed

- A non-DF Ethernet Segment port that leaves its bridge twice in quick
  succession no longer keeps flooding. If the second leave fell within the
  daemon's write, Linux answered as if it could not turn flooding off, and the
  daemon did not try again. It now gives up only after three refused writes in
  a row. This also applies to the first write after a start.
