### Security

- `EvpnService/ApplyEvpnRuntime` now requires `operator_only` access
  instead of `mutating`. The method can remove an entire tenant, rebind
  Ethernet Segments and change `[evpn_core_isolation]` settings that
  bring customer interfaces down. See the
  [gRPC method inventory](../docs/reference/grpc-method-inventory.md).
