### Fixed

- A reload that deletes an EVPN instance with `bridge_vlan`, or changes its
  `bridge` or `bridge_vlan`, removes the instance's entries from the old VLAN.
  Before, remote MACs and MACs synchronized from a multihoming peer stayed in
  the kernel there, also after the daemon stopped, and traffic in that VLAN
  could still go to the old VTEP. On a shared (collect-metadata) VXLAN device,
  the flood entries of a deleted instance stayed too. Reload before you take
  the old VLAN off the bridge or the VXLAN port.
