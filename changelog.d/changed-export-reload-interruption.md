### Changed

- A grouped export-policy reload can pause once to process a queued peer
  departure, Route Refresh or End-of-RIB. During that pause, clients can
  show different policy versions. The reload still waits for the whole group.
