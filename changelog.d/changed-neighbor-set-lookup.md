### Changed

- **Policies with large neighbor sets decide each route faster.** A TOML policy
  statement with `match_neighbor_set` compared the neighbor with every address,
  AS number and peer group in the set, for every route. A set with more than
  four entries of one kind is now looked up directly, so the cost no longer
  grows with the set. The decisions are the same.
