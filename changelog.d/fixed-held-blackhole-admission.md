### Fixed

- During graceful-restart selection deferral, a receiver that misses an
  update can now receive a locally injected blackhole host route without
  waiting for the hold to end when the RIB can prove the receiver's prior
  admission for that key. This also applies after a move out of an update
  group; frozen ordinary routes and outbound prefix limits still apply.
