### Changed

- A grouped export-policy change can pause once for a peer departure,
  Route Refresh or End-of-RIB. Clients can briefly show different policy
  versions. This includes `rbgp config rollback N`, but not automatic
  restoration after a failed, aborted or unconfirmed change.
