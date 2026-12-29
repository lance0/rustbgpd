### Fixed

- `ExplainAdvertisedRoute` and `rbgp rib --prefix PREFIX advertised PEER
  --explain` now use one dataset snapshot to choose a per-client-best candidate
  and to build its statement trace, and build that trace once. Before, a
  dataset refresh during the query could make the answer name a candidate that
  its own trace denied, and the permitted candidate's trace was evaluated
  twice.
