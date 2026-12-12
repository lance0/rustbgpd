### Fixed
- **EVPN Linux dataplane:** EVPN again installs a remote MAC that has only a
  bridge row left in the kernel. Such a row stays behind when the VXLAN row was
  lost (for example after `bridge fdb flush`), EVPN repaired it, and the MAC was
  then withdrawn or the daemon was stopped. The daemon took the row for another
  program's and refused to install the MAC, also after a restart. It now adds
  the missing VXLAN row and leaves the bridge row as it is. This applies to MACs
  behind a single VTEP. A static row still blocks a MAC, on any port.
