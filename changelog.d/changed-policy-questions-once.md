### Changed

- The daemon works out once, when it loads a policy chain, whether the chain
  matches on the AS path as text, on RPKI or ASPA state, or on the neighbor.
  Before, it read all statements of the chain again for each route it sent.
