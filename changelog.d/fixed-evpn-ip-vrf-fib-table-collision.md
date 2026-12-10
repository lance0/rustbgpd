### Fixed

- An `[[evpn_ip_vrfs]]` `table_id` equal to a `[[fib_tables]]`
  `table_id` is now rejected at config load and by runtime
  `SetFibTable` staging, with the same diagnostic style as the
  existing managed-VRF collision check. Previously an unmanaged
  EVPN IP-VRF could share a kernel table with a FIB table: both
  writers install routes with `RTPROT_BGP` and metric 0, so
  whichever side installed first kept the row while the other
  silently withheld, and a dump-to-apply race could overwrite rows.
  **Operator-visible:** configs that previously loaded with a shared
  table_id now fail validation naming the colliding IP-VRF and
  table_id.
