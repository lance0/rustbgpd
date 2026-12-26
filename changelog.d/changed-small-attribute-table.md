### Changed

- The RIB batches cleanup of unused path attributes even on small tables,
  reducing CPU work during single-route withdrawals and replacements. Route
  changes take effect as before. On an idle daemon, unused sets can remain
  in `bgp_rib_attr_intern_global_size` for up to one second.
