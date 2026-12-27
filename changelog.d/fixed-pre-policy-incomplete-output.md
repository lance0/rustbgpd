### Fixed

- If a later page fails after `rbgp rib received PEER --pre-policy`
  has printed routes, the command warns on stderr to discard the partial
  list. JSON still waits for the full walk.
