### Fixed

- EVPN remote-MAC withdrawals now read the live FDB row before deleting it.
  A VXLAN row whose device left its bridge is removed with the VXLAN-only
  shape once the device returns, and a marked row that another controller
  replaced with a different VTEP is left in place.
