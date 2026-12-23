### Upgrade notes

- EVPN with `[[ethernet_segments]]` and `apply_bum_enforcement` on (the
  default): before upgrading, check
  [which VLANs share each CE port](../docs/reference/configuration.md#bum-flooding-on-vlan-aware-bridges).
  Linux floods or suppresses a whole port. If two services on it need different
  actions, the port floods, the CE can receive duplicates, and
  `rbgp evpn instances` shows the service that should not flood as `not-ready`
  with a reason that starts with `BUM:`. Split the trunk or align the
  designated forwarders. On a suppressed port that a segment names as its
  `interface`, VLANs without an EVPN instance, often VLAN 1, lose flooded
  frames too.
- A segment with an `interface` now suppresses flooding on that port only, and
  the first EVPN reconcile pass after the upgrade turns flooding on again on
  the bridge's other ports. A segment without one, or with one that is not a CE-facing port
  of the service's bridge, still covers every CE-facing port that carries the
  service. If other hosts share the bridge, set `interface` to the port that
  leads to the segment; loss of carrier on that port then drains the segment.
  Before you change `interface` later, disconnect the CE from the old port.
