### Fixed

- An earlier encoding refusal no longer forces later export-policy reloads
  off the clean path once the client's policy denies the route and the
  client has caught up. Other eligibility checks still apply.
