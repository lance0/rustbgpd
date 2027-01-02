### Changed

- The Linux SRv6 VPN edge can change VRF devices, SID behavior, locators
  and the shared source address without restarting. Plan, apply and the log
  name VRFs that lose traffic. For disjoint SID changes, the old endpoints
  stay for ten seconds after the local RIB accepts the replacements. An undo
  within that time takes effect at once. See
  [Change a running VRF](../docs/how-to/srv6-vpn-edge.md#change-a-running-vrf).
