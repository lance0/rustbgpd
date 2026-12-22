### Fixed

- After an interrupted Linux unicast FIB table change, rustbgpd retries
  outstanding withdrawals even if another table change follows. It leaves
  routes in tables shared by both recorded configurations alone if you
  remove those tables offline.
- Starting with no FIB tables now finishes withdrawals only when the last
  recorded change was to or from an empty table list. Removing all tables
  offline after a change between two nonempty lists leaves the routes alone.
- Rustbgpd leaves old routes recorded with metric zero in place and saves
  the old record as `fib-owned.json.stale`. On Linux, deleting an IPv4 route
  with metric zero could remove a route with a different metric.
