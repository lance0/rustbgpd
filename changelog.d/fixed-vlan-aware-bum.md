### Fixed

- A non-forwarding or drained Ethernet Segment now suppresses flooded frames
  on VLAN-aware bridges with multiple VXLAN ports or a shared VXLAN device.
  **Before upgrading**, check [which VLANs share each CE port](../docs/reference/configuration.md#bum-flooding-on-vlan-aware-bridges).
  Suppression on a bound port also stops flooding on VLANs without an EVPN
  instance, including the default VLAN. If two services need different
  actions, the daemon restores flooding, reports `NotReady` and can withdraw
  the affected SVI MAC. Split the trunk or align the designated forwarders
  to avoid duplicates.
