### Fixed

- Previously, if export-policy preparation timed out and the reload failed
  before the new policy took effect, a client joining later could receive
  routes that an updated dataset no longer permitted. The daemon now
  discards the unused preparation even if its reply was lost.
