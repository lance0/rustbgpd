### Changed

- A received EVPN Type 5 route with a non-zero ESI is no longer installed in
  the kernel. It stays in the BGP table and is reflected as before. rustbgpd
  installed such a prefix with the L3VNI and the MAC in the route, and a Linux
  VTEP dropped the traffic. **Operator-visible:** one setup passed traffic until
  now: the MAC in the route is the Router MAC of the remote VTEP. If you use it,
  set `overlay_index_mode = "interface_less"` on the sender before you upgrade
  the receivers. Another route for the prefix, without an ESI, is installed.
  After an upgrade, rustbgpd removes the kernel rows of the old version.
- In `evpn_ip_vrf_remote_prefix_drops`, a Type 5 route with an ESI now always
  has the reason `unsupported_esi_overlay_index`. The reasons
  `dual_overlay_indexes`, `esi_overlay_no_linked_l2vni`,
  `missing_esi_overlay_router_mac`, `unresolved_esi_overlay_index`,
  `unsupported_all_active_esi_overlay_index` and `ambiguous_esi_overlay_index`
  are gone.
- A configuration with `overlay_index_mode = "esi"` still loads, but now logs a
  warning: no receiver that we tested or found documented forwards traffic to
  such prefixes. `--check --strict` fails on this warning.
