### Fixed

- `ExplainAdvertisedRoute` and `rbgp rib --prefix PREFIX advertised PEER
  --explain` now choose a per-client-best candidate and build its statement
  trace from one export-policy evaluation with a single dataset snapshot.
  Before, a dataset refresh during the query could make the answer name a
  candidate that its own trace denied, and the permitted candidate's trace was
  evaluated twice.
