### Fixed

- A policy reload can now move a returning unicast client to an existing
  group while its initial table is still arriving, without copying the
  whole old table in one routing task turn.
