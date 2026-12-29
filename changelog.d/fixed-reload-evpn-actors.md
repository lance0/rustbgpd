### Fixed

- A reload that adds an EVPN L2VNI, an `advertise_svi_mac` instance, an
  IP-VRF, or a tenant teardown that needs an actor the daemon did not start
  now stages the restart for those EVPN tables instead of failing the reload.
  Independent neighbor, policy, or other live edits in the same reload are
  still applied, and the EVPN edit stays pending in the config file for the
  next start.
- The reload preview, SIGHUP, config transactions and rollback use the EVPN
  actors the daemon started with, even after a reload removes all EVPN tables.
  A runtime-only `ApplyEvpnRuntime` edit can still leave the preview and
  SIGHUP comparing [different tables](../docs/reference/reload-matrix.md#evpn_instances-evpn_ip_vrfs-ethernet_segments).
