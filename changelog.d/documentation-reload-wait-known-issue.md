### Documentation

- The [known issues](../docs/reference/known-issues.md#open-issues) entries
  for policy-reload and bulk-input waits now state the v0.86.0 measurements
  at 700 route-server clients and 400,400 IPv4 routes: about 300 ms worst
  wait in each reload window and about 470 ms in the bulk window, up from
  45–60 ms and 131 ms on the v0.85.0 release candidate. They name the two
  v0.86.0 fixes behind the rise, report the smaller first-window wait after
  the reload pre-staging change, and keep the earlier measurements as
  history.
