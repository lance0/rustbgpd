### Changed

- The published config JSON Schema now states the daemon's fixed numeric
  limits, so editors and schema checks flag out-of-range values before the
  daemon rejects them. Covered fields include gRPC UDS socket mode, BFD
  profile intervals and multiplier, RPKI cache intervals and record caps,
  BMP collector reconnect interval and version, MRT dump interval, gNMI
  dial-out delays, EVPN VNI/VLAN/Ethernet Tag and managed-netdev limits,
  FIB table IDs and ECMP caps, neighbor and peer-group slow-peer/GR/LLGR
  and MSS limits, policy graph/prepend/EVPN route-type limits, inbound
  admission prefix lengths, unnumbered RA interval, and global ASN and
  dynamic-neighbor limit.
- `discard_path_attributes` is no longer marked as requiring unique items in
  the schema: the daemon accepts repeats and deduplicates them.
