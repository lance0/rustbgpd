### Fixed

- A cold first-group build now advances one page between retirement pages of
  a paged source departure or graceful-restart expiry. **Operator-visible:** a
  new client joining while a large peer goes down or a graceful-restart timer
  expires no longer has its initial table built from the start repeatedly
  before receiving routes and End-of-RIB.
