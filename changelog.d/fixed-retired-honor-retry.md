### Fixed

- An unchanged reload now withdraws routes kept by a dynamic neighbor
  that refused an `honor_graceful_shutdown` or `honor_blackhole` change
  without Route Refresh and then disconnected. Previously the reload
  could report success while those routes remained until restart expiry.
