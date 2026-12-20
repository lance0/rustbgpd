### Fixed

- A cold single-best first-group build now advances one private discovery or
  repair page after each retirement page of a paged source departure or
  graceful-restart expiry; registration and publication wait until the
  departure ends. Per-client-best builds still wait for the departure and can
  be restarted by a large one. **Operator-visible:** a new single-best client
  joining while a large peer goes down or a graceful-restart timer expires no
  longer has its initial table built from the start repeatedly before
  receiving routes and End-of-RIB.
