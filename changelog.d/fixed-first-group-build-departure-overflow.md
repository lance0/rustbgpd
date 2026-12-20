### Fixed

- A cold first-group build now advances one private discovery or repair page
  after each retirement page of a paged source departure or graceful-restart
  expiry; registration and publication wait until the departure ends.
  **Operator-visible:** a new client joining while a large peer goes down or
  a graceful-restart timer expires no longer has its initial table built
  from the start repeatedly before receiving routes and End-of-RIB.
