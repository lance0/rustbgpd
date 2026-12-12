### Fixed

- A live peer that missed a session-state query after an import-policy
  change or rollback could keep routes accepted under the previous policy.
  The daemon now requests Route Refresh instead of waiting for another edit.
  A slow session gets up to two more seconds to accept the request, shared by
  all peers of the operation, and readiness is served meanwhile. If a live
  session never answers, the edit now fails and is rolled back instead of
  reporting success; a rollback or in-place neighbor update that cannot get an
  answer is reported as `known_divergence` and takes the recovery fence. A
  successful request does not mean the peer has finished replaying routes.
