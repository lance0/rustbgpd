### Changed

- A grouped export-policy reload can pause once to process a queued peer
  departure, Route Refresh or End-of-RIB. During that pause, clients can
  show different policy versions. If the remaining clients can't switch
  together, the reload applies the policy to them individually. It still
  waits for the whole group.
