### Added

- **Alpha, Linux only:** the [SRv6 VPN edge](../docs/how-to/srv6-vpn-edge.md)
  advertises connected and static VRF routes as VPNv4 and VPNv6. Enable
  import by Route Target to install SRv6 tunnels to remote services.
  [uSID domains](../docs/how-to/srv6-vpn-edge.md#use-a-usid-domain) can use
  ordinary Linux DT endpoints for the final service SID.
  `rbgp vrf` shows readiness and why routes are waiting or rejected. An import
  waits while a route in the VRF table hides its SID. Two
  [source rules](../docs/how-to/srv6-vpn-edge.md#keep-customers-and-tunnels-in-the-right-table)
  prevent this and are required for an imported default route.
  [Change VRFs and route targets](../docs/how-to/srv6-vpn-edge.md#change-a-running-vrf)
  with a reload or a confirmed transaction.
  Keep the `srv6-v1-*` and `srv6-encap-v1-*` files in `runtime_state_dir`
  after a crash. The daemon needs them to identify its SIDs and tunnels.
