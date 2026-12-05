### Changed

- A peer can keep up to two small UPDATEs (16 routes or fewer) queued for
  the RIB without waiting for other peers. Further small UPDATEs share the
  fleet budget in units of at least 16 routes, limiting how many can queue
  ahead of another peer's UPDATE during a refresh burst.
