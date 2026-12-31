### Security

- `EvpnService/ApplyEvpnRuntime` is now `operator_only` (previously
  `mutating`). Its scope widened past single additive L2VNI/IP-VRF apply to
  multi-object deletes, redefines, atomic tenant teardown, Ethernet Segment
  removal/rebinding (matching `SetEthernetSegmentDrain`'s blast radius), and
  `[evpn_core_isolation]` updates that can administratively bring CE
  interfaces down. See the
  [gRPC method inventory](../docs/reference/grpc-method-inventory.md).
