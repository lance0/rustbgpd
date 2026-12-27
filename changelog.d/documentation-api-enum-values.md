### Documentation

- Document which enum values the gRPC API never returns: `EVENT_SEVERITY_ERROR`
  is reserved, `EVPN_RUNTIME_LIFECYCLE_ACTIVATING` and `_DELETING` are reserved
  coordinator phases, and the VPN, labeled-unicast, and RT-Constrain
  `AddressFamily` values are request selectors only. The proto comments and
  [API reference](../docs/reference/api.md) now state each case.
