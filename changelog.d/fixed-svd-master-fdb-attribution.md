### Fixed

- On a shared VXLAN device, Linux EVPN now uses the port’s VLAN-to-VNI mapping to identify the bridge leg of a remote MAC. Startup cleanup can remove a marked bridge entry even when its VXLAN destination is already gone.
