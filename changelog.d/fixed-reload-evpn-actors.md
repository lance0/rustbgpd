### Fixed

- A reload that adds an EVPN L2VNI, an `advertise_svi_mac` instance, an
  IP-VRF, or a tenant teardown that needs an actor the daemon did not start
  now stages the restart for those EVPN tables instead of failing the reload.
  Independent neighbor, policy, or other live edits in the same reload are
  still applied, and the EVPN edit stays pending in the config file for the
  next start.
- The reload preview, SIGHUP, config transactions, and rollback now agree on
  that restart verdict. They keep using the EVPN actors the daemon started
  with, also after a reload has removed all EVPN tables, rather than inferring
  them from the current running config.
