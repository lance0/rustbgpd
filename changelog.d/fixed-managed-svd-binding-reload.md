### Fixed

- Changes to `[[evpn_instances]]` that add, remove or remap a VLAN on a
  startup-managed SVD now require a restart. SIGHUP keeps the committed
  EVPN model and still applies independent edits. `rustbgpd --diff`, the
  reload log and `rbgp config last-reload` identify the affected mappings.
  `ApplyEvpnRuntime` refuses these changes, including validation-only requests.
