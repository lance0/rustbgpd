### Fixed

- EVPN VTEPs now combine Type 2 changes and leave at least 50 ms between
  event-triggered routing-table refreshes. New local bindings wait for a fresh view
  of remote ownership. Gateway and alias resolution no longer rescan all
  previous candidates for each MAC or next hop.
