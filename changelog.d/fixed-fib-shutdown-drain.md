### Fixed

- Shutting down the daemon while the general FIB task is waiting to subscribe
  to RIB route or install-candidate updates, or after a shutdown interrupts a
  multipart kernel route dump, now still withdraws the routes that task owns
  within the existing shutdown deadline instead of leaving them installed
  until the next start reconciles the ownership receipt.
