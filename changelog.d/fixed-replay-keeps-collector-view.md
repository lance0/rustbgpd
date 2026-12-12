### Fixed
- A failed outbound replay no longer clears a BMP collector's view before
  the RIB has admitted the replay. If the RIB queue cannot take it, no BMP
  reset or replay traffic is sent, so the collector keeps its current view.
