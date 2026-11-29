### Fixed

- A paced unicast export-policy reload or rollback that moves the last
  member out of a group releases its old table in pages after committing.
  Single-best policy denials and the route-server control index share that
  page budget. The daemon logs when the old group has released its final page and
  identifies the SIGHUP policy batch that moved its members.
