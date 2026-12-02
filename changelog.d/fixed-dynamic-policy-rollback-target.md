### Fixed

- A policy rollback no longer requires a RIB reply for a dynamic neighbor
  that acknowledged its previous export policy before registration. Neighbors
  already registered in the same rollback still require their own replies.
