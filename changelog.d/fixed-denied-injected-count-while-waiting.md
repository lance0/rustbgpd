### Fixed

- After a restart, while one address family still waited, a client whose first
  table went out in pages did not count injected blackhole and host routes of
  that family that its export policy denied. Its count of denied routes was too
  low by those routes. It is now the same as when the table goes out in one
  step.
