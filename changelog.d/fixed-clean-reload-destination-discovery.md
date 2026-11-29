### Fixed

- A clean export-policy reload discovers routes for a new destination group in
  bounded pages, so preparing the group no longer copies every Loc-RIB prefix
  before the RIB can service another update.
