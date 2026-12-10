### Fixed

- When a peer disconnects after accepting an import policy change but before
  its Route Refresh requests have been dispatched, committing the change now
  withdraws routes retained by Graceful Restart on that connection. Rolling
  back the change leaves those routes in place.
