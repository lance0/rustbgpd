### Fixed

- Retired EVPN FDB nexthop IDs confirmed as still referenced by a live kernel
  FDB row or surviving group are now marked as held by reference and checked
  again every 60 seconds (the periodic drift sweep may add one more check in the same interval) instead of repeating full kernel FDB and nexthop
  reference checks on each reconcile pass. Newly retired IDs are still checked
  at once, transient kernel delete failures keep retrying on each reconcile
  pass, shutdown runs a final check on held IDs, and no ID is deleted without a
  fresh same-pass reference check. A shutdown with only retired IDs left can
  now take up to 5 seconds if the kernel check hangs; it used to be instant.
