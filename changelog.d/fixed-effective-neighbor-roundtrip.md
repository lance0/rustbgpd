### Fixed

- Applying a neighbor's existing default or inherited settings no longer resets
  its BGP session. `rbgp config diff` and `rustbgpd --diff` mark the change as
  `configuration only` (`config_only` in JSON). An explicit value still overrides
  later peer-group changes until you remove it or undo the transaction.
