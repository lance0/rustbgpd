### Upgrade notes

- Operators matching dynamic-neighbor or policy mutation status codes should
  accept `FAILED_PRECONDITION` for refusals where the request is well formed
  but the live listener, peer-group, BFD or `.rpol` namespace state forbids
  it; those refusals used to report `INTERNAL` or `INVALID_ARGUMENT`.
- `ApplyEvpnRuntime` clients that treat only `EVPN_RUNTIME_APPLY_NOOP` as
  "nothing to do" now receive `EVPN_RUNTIME_APPLY_COMMITTED` for a binding-only
  or `[evpn_core_isolation]`-only change; `plan.bindings_changed` and the
  unchanged `runtime.generation` distinguish it from a row change.
