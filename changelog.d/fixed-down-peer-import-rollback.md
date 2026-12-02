### Fixed

- A failed policy reload no longer triggers a safety stop solely because a
  neighbor stayed down while its import policy changed and was restored.
  If the connection ended during the reload, rollback requires confirmation
  from the RIB that no routes or outstanding work survived. In either case
  the neighbor keeps any refresh it already owed.
