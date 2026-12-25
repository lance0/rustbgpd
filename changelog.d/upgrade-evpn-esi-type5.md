### Upgrade notes

- `rustbgpd --check --strict` now fails for a configuration with
  `overlay_index_mode = "esi"`, because of the new warning. The daemon still
  starts with it. **Action:** set `"interface_less"`, or `"gateway_ip"` if the
  receivers support it, or run the check without `--strict`.
- An upgraded VTEP no longer forwards to EVPN Type 5 prefixes with an ESI. This
  worked in one setup: the MAC in the route is the Router MAC of the remote VTEP.
  **Action:** set `overlay_index_mode = "interface_less"` on the sender before
  you upgrade the receivers. On a normal stop, the old version removes its
  kernel routes, so traffic ends there. If it was killed or crashed, the new
  version counts the refused route in `evpn_ip_vrf_remote_prefix_drops` at once,
  but the old kernel routes keep forwarding until the cleanup of old rows. That
  runs at the first check after 500 seconds;
  `RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS` in the environment of the daemon
  changes the delay.
