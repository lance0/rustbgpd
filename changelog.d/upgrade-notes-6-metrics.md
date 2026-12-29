### Upgrade notes

- **Dashboards and alerts.** If you use the shipped
  [dashboards](../docs/how-to/grafana.md) and alert rules, install the new
  files. The EVPN dashboard includes shared MAC labels in move age. Check
  clock sync on `MrtDumpStale`. Review changed HELP text, including
  `bmp_replay_attempts_total` (initial connect counts). Check these queries:
  - `bgp_rib_readiness_query_wait_seconds`: `seam="selection_release"` is now
    `seam="route_selection"`. The `/readyz` text
    `RIB selection-deferral release stalled` is now
    `RIB route selection stalled`. The cause `selection_release` of
    `bgp_rib_paced_fallback_total` does not change.
  - `bgp_rpki_task_restarts_total{task="aspa_forwarder"}` is gone;
    `task="vrp_forwarder"` counts both. The log no longer has
    `task=AspaForwarder`.
  - `evpn_es_auto_esi_state{state="unsupported"}` and `kind="policy_context"` of
    `bgp_rib_stale_session_message_ignored_total` are gone. The first was always
    0, the second was never reported.
  - `evpn_ip_vrf_remote_prefix_drops`, `evpn_l2_remote_route_drops` and
    `evpn_es_ac_gate` disappear instead of staying at 0. Use
    `sum(...) or vector(0)` if you need the 0. `evpn_ip_vrf_originated_routes`,
    `evpn_duplicate_mac_*` and `evpn_df_role` leave with their IP-VRF, L2VNI or
    segment.
  - At most 256 MACs have their own `evpn_duplicate_mac_*` label. Look for
    others under `mac="_other"`.
- **Metrics that can rise after the upgrade.**
  - `BgpPolicyEvalErrors` can fire for an export policy that already failed
    before. `bgp_policy_eval_errors_total{direction="export"}` missed failures
    shared by several neighbors, and now counts each once.
  - `BmpLocRibSourceDrops` fires for the new `reason="encode_error"` of
    `bmp_loc_rib_source_drops_total`: a best route was too large to encode, and
    the collector got a withdrawal.
  - `bgp_update_malformed_total` now includes UPDATEs that reset the session for
    a wrong inner length. `bgp_update_malformed_causes_total` has them as
    `disposition="session_reset"`, `reason="attribute_list"`,
    `type_code="none"`. `bgp_evpn_nlri_discarded_total`,
    `bgp_evpn_nlri_discarded_by_type_total` and `bgp_bgpls_nlri_discarded_total`
    no longer count routes from such UPDATEs.
  - `evpn_ip_vrf_observed_routes_filtered_total` can rise faster, and
    `bgp_exact_export_rejections_total` can include refusals that were missed.
  - Expect more pending clients in `rbgp config last-reload` (`pending_peers`,
    `oldest_pending_seconds`), `rbgp neighbor` (`outbound_resync_pending`,
    `outbound_dirty_seconds`), `bgp_rib_outbound_dirty_peers` and
    `bgp_rib_outbound_dirty_oldest_seconds`. A client whose policy changes
    during a restart hold stays pending until the hold ends. If a reload falls
    back to a resync, the age counts from the start of the reload.
  - `bgp_rib_paced_fallback_total{job="reload_build"}` now also counts clients
    outside update groups.
- **Metrics that can fall.**
  - `bgp_outbound_prefix_blocked_total` and
    `bgp_policy_routes_total{direction="export"}` rise less for clients at their
    outbound prefix maximum. Check alert thresholds.
  - `notifications_sent`, `bgp_notifications_sent_total`, the NOTIFICATION part
    of `bgp_messages_sent_total` and sent events now cover only messages queued
    on the connection. That does not prove delivery.
- **Metrics that appear earlier or read 0.**
  - Use `bgp_peer_session_established` to see if a session is up, not a missing
    series. `bgp_peer_slow`, `bgp_peer_outbound_queue_depth` and, with
    `retain_pre_policy`, `bgp_import_retained_routes` can now read 0 before the
    first session. A second connection that loses no longer resets the
    live session's slow flag or queue depth.
  - `bgp_peer_info`, `bgp_rfc8212_missing_import_policy` and
    `bgp_rfc8212_missing_export_policy` now include interface-only neighbors
    that are not discovered yet, as `peer="interface:NAME"`.
  - `bgp_gr_timer_expired_total` starts at 0, so `rate()` shows the first
    expiry.
  - `bgp_blackhole_discard_active` reads 0 when the daemon has lost its record
    of installed routes (`ownership_state_unavailable`).
