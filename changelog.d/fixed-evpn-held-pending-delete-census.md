### Fixed

- Retired EVPN FDB nexthop IDs confirmed as still referenced by a live kernel
  FDB row or surviving group are now marked as held by reference and re-checked
  on the periodic drift cadence instead of repeating namespace-wide kernel FDB
  and nexthop dumps on every reconciliation drain pass. Newly retired IDs are
  still checked at once, transient kernel delete failures keep retrying on
  drain passes, and no ID is deleted without a fresh same-pass reference
  census.
