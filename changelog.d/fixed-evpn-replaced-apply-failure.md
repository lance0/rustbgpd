### Fixed

- On L2VNI changes `rbgp evpn instances` and `evpn_current_apply_failures`
  drop stale errors even if a probe or snapshot fails. Unchanged bindings keep
  errors until a complete plan. Old reports cannot change the new SVI MAC
  route. Unconfigured links show ownership stamps across device classes.
- IP-VRFs require unique RDs. Removal or redefinition clears install drops
  even during read failures. Reusing an L3VNI after changing name, table, VRF
  or VXLAN device requires fresh routes. Router MAC moves defer route removal
  until outstanding kernel writes settle.
- After a temporary IPv6 MTU drop, EVPN retries the L3 neighbor's `proto bgp`
  mark so startup does not skip it and subsequent neighbors.
