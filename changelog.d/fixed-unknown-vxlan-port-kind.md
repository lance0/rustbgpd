### Fixed

- Deleting or moving an EVPN instance could leave forwarding entries on
  a detached VXLAN device or a shared port that lost its VNI mapping
  without warning. rustbgpd now retries and [warns if entries may remain](../docs/how-to/evpn-vtep-troubleshooting.md#remote-macs-left-in-an-old-bridge-vlan)
  unless a complete interface list confirms device deletion. If a write
  got no reply and its MAC was withdrawn while the mapping was missing,
  rustbgpd does not remove that entry when the mapping returns.
