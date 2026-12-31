### Fixed

- When export policy stops offering a rejected BGP-LS or RT membership route,
  a later rejection of that route counts as a new refusal. Retries of a
  continuing refusal still count once.
