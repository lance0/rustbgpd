### Upgrade notes

- Use `rbgp` v0.82.0 or later to check config freshness on a daemon from
  v0.82.0 or later. The v0.80 and v0.81 clients cannot read fractional
  seconds in `config-last-persist`. They fall back to process start time and
  can warn about a change the daemon itself saved.
- Correction to the v0.86.0 [family read migration](../docs/how-to/deployment.md#bounded-family-reads):
  `rbgp` v0.80.0 through v0.82.0 can still read BGP-LS routes and topology.
  Use v0.83.0 or later for `evpn`, `evpn diagnose` and `rib vpn|labeled|rtc`.
- A whole `ListFlowSpecRoutes` response (`page_size = 0`) can list the
  same rules in a different order across the v0.82.0 upgrade. Compare
  rules by key, not by row number. For a defined order, use paged reads
  on v0.86.0 or later.
- Since v0.90.0, `last_error` for an aggregate prefix limit starts with
  `aggregate max-prefix limit exceeded:` rather than `max-prefix limit
  exceeded:`. Monitor `bgp_max_prefix_latched` for a shutdown latch instead
  of matching that text.
- `prepare-restart` requires both `rbgp` and the running daemon to be at
  least v0.90.1. Before [rolling back](../docs/how-to/deployment.md#rollback)
  to v0.80.0 or v0.80.1, drain traffic if a Graceful Restart neighbor will
  stay down. Those releases can wait the full restart window before
  advertising routes to neighbors that have returned.
