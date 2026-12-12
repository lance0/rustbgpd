### Fixed

- EVPN now advertises hosts that the Linux bridge learned before the daemon
  started, and withdraws or advertises hosts whose neighbor events were lost
  in a burst. The daemon compares its local hosts with the kernel bridge FDB
  at startup, after a loss, when a bridge port or an EVPN instance changes,
  and once a minute. Before this, such a host stayed unadvertised or stale
  until it moved. IP bindings are not compared
  ([EVPN VTEP setup](../docs/how-to/evpn-vtep-setup.md#local-mac-origination-and-static-host-fdb-entries)).
  **Operator-visible:** `evpn_local_observations_dropped_total` has a new
  `reason="netlink_overrun"`, counted once each time the kernel drops
  notifications because the socket buffer is full.
