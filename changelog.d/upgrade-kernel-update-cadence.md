### Upgrade notes

- Budget CPU for more frequent FIB scans under continuous route changes.
  With 1M IPv4 routes and 20 changes/s, the daemon used about 62% of one
  core instead of 38% in a one-minute Linux test. Small tables cost much
  less. Allow up to roughly three passes plus 200 ms for scheduling (about
  14 s in this test). The last changes reached the kernel 6.3 s after the
  stream stopped. See [kernel update timing](../docs/reference/operations.md#kernel-updates-under-steady-route-changes).
