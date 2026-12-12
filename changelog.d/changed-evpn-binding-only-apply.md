### Changed

- `ApplyEvpnRuntime` with only an Ethernet Segment binding (interface,
  recovery delay) or `[evpn_core_isolation]` change now reports the apply as
  committed with a "bindings updated" message instead of NOOP; the dry run
  names the binding update too.
