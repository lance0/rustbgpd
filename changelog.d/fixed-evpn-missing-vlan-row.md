### Fixed

- Removing an interface no longer makes the EVPN dataplane withdraw live remote
  MACs on a VLAN-aware bridge. While one interface goes away, the kernel can
  leave another one out of the lists the daemon reads. The daemon took a bridge
  port that was missing from the VLAN list for a port without VLANs, marked the
  VNI "not ready" and removed its MACs until the next check. It now reads the
  lists again at once, and keeps the installed MACs if a port's state stays
  unclear.
- The interface and bridge VLAN reads before each EVPN forwarding update now
  have a 30-second limit. Before, a lost kernel reply could stop all further
  updates until a restart.
