### Fixed

- A new peer no longer waits for proof space that finishing other initial
  replays cannot free. If a peer in recovery still needs the shared proof
  and the new table cannot fit, the RIB sends that table in one turn.
