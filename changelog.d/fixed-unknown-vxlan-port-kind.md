### Fixed

- After an incomplete interface list or a VXLAN port detachment, deleting
  or moving an EVPN instance could leave forwarding entries on a shared
  device without warning. When the VNI mapping disappears and rustbgpd cannot tell whether
  the device was shared, it now retries and [warns if entries may remain](../docs/how-to/evpn-vtep-troubleshooting.md#remote-macs-left-in-an-old-bridge-vlan).
