### Fixed

- EVPN VTEPs now combine Type 2 changes into at most one event-triggered
  routing-table refresh per 50 ms. New local bindings wait for a fresh view
  of remote ownership. Gateway and alias resolution no longer rescan all
  previous candidates for each MAC or next hop.
