### Fixed

- A live peer that missed a session-state query after an import-policy
  change or rollback could keep routes accepted under the previous policy.
  The daemon now requests Route Refresh instead of waiting for another edit.
  A successful request does not mean the peer has finished replaying routes.
