### Fixed

- On a shared VXLAN device, Linux EVPN uses the port's VLAN-to-VNI mapping to identify the bridge leg of a remote MAC. It preserves a master-only entry unless the kernel reports the BGP protocol stamp, and leaves a MAC untouched if either leg belongs to another writer. Nexthop cleanup preserves groups still referenced by kernel FDB rows and the members of surviving groups.
- If a tracked MAC loses its VXLAN forwarding row, Linux EVPN restores that row without taking ownership of the remaining bridge entries. Withdrawal removes only the restored row.
