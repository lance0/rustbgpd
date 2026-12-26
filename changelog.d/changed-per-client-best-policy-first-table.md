### Changed

- A route-server client with `per_client_best = true` and an export policy
  now gets its first table in pages, as a client without a policy does. The
  RIB used to rank the whole table and evaluate the policy in one step, and
  other neighbors' updates waited for it. The same applies when such a client
  is resynchronized. A page is limited by the number of candidate paths that
  the policy checks, so prefixes with many denied paths take more pages, not
  longer ones.
  **Operator-visible:** if input changes a prefix while the first table is
  being built, the policy runs again for its paths. The hit counters of
  `rbgp policy stats` count each run, so a term can count a route more than
  once. A client whose policy reads the client's own address, ASN or neighbor
  set shares no table with others and still gets its first table in one step.
