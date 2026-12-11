### Fixed

- Linux EVPN bounds request waits for single-destination, peer-sync and flood
  FDB entries. After a lost write acknowledgement, the reconciler checks a
  fresh FDB dump before issuing dependent writes. On shared VXLAN devices it
  uses the port's VLAN-to-VNI mapping to recognize the bridge leg of a remote
  MAC, avoiding repeated writes for a converged MAC. Replacing the request
  socket leaves multicast observations connected. L3, FDB nexthop-group
  programming and raw nexthop requests are unchanged.
