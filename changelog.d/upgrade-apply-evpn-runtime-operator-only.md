### Upgrade notes

- `EvpnService/ApplyEvpnRuntime` now requires an `operator` principal and a
  listener whose `max_tier` permits `operator_only`. Automation principals
  calling `ApplyEvpnRuntime` now receive `PERMISSION_DENIED`; map that
  principal to `operator` in `[security.grpc.roles]` or route EVPN runtime
  applies over an operator-tier listener.
