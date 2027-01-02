### Added

- **Linux alpha:** the [SRv6 VPN edge](../docs/how-to/srv6-vpn-edge.md)
  advertises connected and static VRF routes as VPNv4/VPNv6. Import by Route
  Target installs SRv6 tunnels. [uSID
  domains](../docs/how-to/srv6-vpn-edge.md#use-a-usid-domain) can use Linux DT
  endpoints for the final service SID. `rbgp vrf` shows readiness, waits and
  rejections. Imports wait if a VRF route hides the SID. Two [source
  rules](../docs/how-to/srv6-vpn-edge.md#keep-customers-and-tunnels-in-the-right-table)
  prevent this and are mandatory for imported defaults. [Change
  VRFs](../docs/how-to/srv6-vpn-edge.md#change-a-running-vrf), devices, route
  targets, SID behavior, locators and the shared source address by reload or
  confirmed transaction. Plan, apply and logs name VRFs that lose traffic. For
  disjoint SIDs the old endpoints stay at least 10 seconds after local RIB
  acceptance; an undo in that time takes effect at once. VRF removal records VPN forwarding
  loss across restarts for GR and LLGR. Keep `srv6-v1-*` and `srv6-encap-v1-*`
  in `runtime_state_dir` after a crash to identify owned SIDs and tunnels.
