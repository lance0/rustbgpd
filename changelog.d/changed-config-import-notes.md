### Changed

- `rbgp config import` names the rustbgpd setting to use for more source
  lines that it does not translate, among them Add-Path, private AS removal,
  outbound prefix limits, restart timers, best-path options and RPKI caches.
  A line that asks for what rustbgpd always does, such as FRR
  `bgp always-compare-med`, is no longer reported and no longer causes exit
  code 2. The list of defaults has at most eight entries, chosen for the role
  found in the source, and names the guide to read (`guide` in the JSON
  report).
- For FRR sources the import now sets `honor_graceful_shutdown = true`, as FRR
  lowers `LOCAL_PREF` on eBGP routes tagged `GRACEFUL_SHUTDOWN`, and sets
  `gr_peer_restart_time_max` as well as `gr_stale_routes_time` from
  `bgp graceful-restart stalepath-time`, which in FRR also bounds the outage.
