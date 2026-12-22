### Fixed

- Export-policy reloads that keep the same routes allowed or denied could
  re-run the exact route check for every later client once an update group
  held more than eight different export settings. Those reloads now reuse
  earlier results for up to 128 settings per route form (256 per group)
  without keeping per-route data, so they are cheaper when many clients share
  settings. Ordinary grouped updates and initial member replay keep their
  previous limits. Cache overflows are now counted in
  `bgp_rib_paced_fallback_total` with `cause="probe_cache_cap"` and the job
  label that hit the limit (including `job="grouped_distribution"`).
