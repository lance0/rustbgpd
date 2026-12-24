### Fixed

- When a dynamic peer takes a deleted neighbor's address, rolling back the
  deletion now honors the latest drain, undrain, disable or enable at that
  address, even on retry. An explicit enable also clears any prefix-limit
  or session-crash stop saved with the deleted neighbor.
