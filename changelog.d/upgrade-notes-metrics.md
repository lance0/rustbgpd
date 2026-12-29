### Upgrade notes

- One forwarder now carries both the VRP and the ASPA tables.
  `bgp_rpki_task_restarts_total{task="aspa_forwarder"}` is gone, and
  `task="vrp_forwarder"` counts panics of the shared forwarder. The fatal RPKI
  log no longer reports `task=AspaForwarder`. Update alerts and dashboards that
  select either name; the shipped alert rules match every `task` and need no
  change.
- The `BgpPolicyEvalErrors` alert can now fire for an export policy that failed
  before the upgrade too. `bgp_policy_eval_errors_total{direction="export"}`
  used to miss failures shared by several neighbors. It now counts each once,
  not once per neighbor.
- `bgp_update_malformed_total` now includes UPDATEs that reset the session
  because of a wrong inner length. `bgp_update_malformed_causes_total` counts
  them with `disposition="session_reset"`, `reason="attribute_list"` and
  `type_code="none"`. `bgp_evpn_nlri_discarded_total`,
  `bgp_evpn_nlri_discarded_by_type_total` and `bgp_bgpls_nlri_discarded_total`
  no longer count routes from an UPDATE that resets the session.
- `evpn_ip_vrf_observed_routes_filtered_total` can rise faster. Every scan
  counts the routes it rejects, and scans are no longer missed.
- `bgp_blackhole_discard_active` now reads 0 when the daemon has lost its record
  of installed routes (reason `ownership_state_unavailable`).
- Use `bgp_peer_session_established` to see whether a session is up, not a
  missing series. `bgp_peer_slow`, `bgp_peer_outbound_queue_depth` and, with
  `retain_pre_policy`, `bgp_import_retained_routes` can now read 0 before the
  first session. A losing or late second connection no longer resets the first
  two for the live session.
- `bgp_peer_info`, `bgp_rfc8212_missing_import_policy` and
  `bgp_rfc8212_missing_export_policy` now include interface-only neighbors that
  are not discovered yet, as `peer="interface:NAME"`.
- `bgp_gr_timer_expired_total` now starts at 0, so `rate()` can show the first
  expiry. It used to appear with the value 1.
- Remove queries for `evpn_es_auto_esi_state{state="unsupported"}`, which always
  read 0, and for `kind="policy_context"` of
  `bgp_rib_stale_session_message_ignored_total`, which was never reported. Both
  are gone. `evpn_df_role` series now disappear with their segment or VNI.
- If you use the shipped [dashboards](../docs/how-to/grafana.md) and alert rules,
  install the new files. The overview dashboard now keeps several daemons apart
  and shows BMP Loc-RIB drops. `RpkiCacheDataNearExpiry` calls its time an
  estimate, `BgpSendHoldExpired` no longer says that the session ended, and
  `BgpMaxPrefixLimitTooHigh` asks you to compare the 30-day peak with current
  use.
- `bmp_replay_attempts_total` counts as before. Its help text now says that a
  collector's first connection is included.
