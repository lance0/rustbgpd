### Fixed
- **EVPN Linux dataplane:** EVPN again installs a remote MAC that has only a
  bridge row left in the kernel. `bridge fdb flush` on the VXLAN device, for
  example, removes only the VXLAN row. The daemon then took the remaining bridge
  row for another program's and refused to install the MAC: a multihomed MAC
  right after the flush, a MAC behind a single VTEP once it was withdrawn or the
  daemon restarted. It now adds the missing VXLAN row and leaves the bridge row
  as it is. A static row still blocks a MAC, on any port, also when it is only
  the `vlan 1` copy of a row on a VLAN-unaware bridge. That now includes a MAC
  that the daemon had installed itself and whose VXLAN row gets lost. A MAC that
  can't be installed yet also no longer delays a member change of its nexthop
  group.
