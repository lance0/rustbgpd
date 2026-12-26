### Fixed

- Seeded zero baselines for bounded loss, error, flap, and policy-transition
  poll alert metrics (`bgp_event_stream_lagged_total`,
  `bmp_source_drops_total`, `bmp_loc_rib_source_drops_total`,
  `bmp_collector_drops_total`, `bmp_control_event_drops_total`,
  `bgp_policy_eval_errors_total`, `bgp_blackhole_discard_rejected_total`,
  `bgp_session_flaps_total`, `bgp_session_established_total`, and
  `bgp_rib_policy_transition_actor_poll_duration_seconds`) so `increase()`
  alerts detect the first event on a fresh daemon, peer, collector, or
  watcher.
- Emitted the `SIGHUP settled with an authoritative partial runtime receipt`
  warning during graceful shutdown drain when an in-flight sequential reload
  completes with a known-partial receipt.
- Tightened Prometheus alert thresholds, annotations, Grafana dashboard
  expressions/legends/descriptions, and log troubleshooting documentation so
  reported counts, multi-instance labels, zero EVPN gauges, and log
  expectations match runtime behavior.
