### Fixed

- EVPN now advertises hosts that the Linux bridge learned before the daemon
  started. It also corrects hosts whose neighbor events were lost in a burst:
  before this, a host that was gone could stay advertised indefinitely, and a
  new host could stay unadvertised. The daemon compares its local hosts with
  the kernel bridge FDB at startup, after a loss, when a bridge port or an
  EVPN instance changes, and once a minute. IP bindings are not compared
  ([EVPN VTEP setup](../docs/how-to/evpn-vtep-setup.md#local-mac-origination-and-static-host-fdb-entries)).
  **Operator-visible:** `bgp_netlink_subscription_overruns_total` gains the
  `evpn` actor, counted once each time the kernel reports that it dropped
  neighbor, link or route notifications because the EVPN socket buffer was
  full.
