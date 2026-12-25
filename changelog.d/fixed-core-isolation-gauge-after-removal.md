### Fixed

- `evpn_es_core_isolation_state` no longer stays at `action_failed` after
  `[evpn_core_isolation]` and its Ethernet segment are removed in one reload and
  the first attempt to raise the member link fails. The series ends once the
  link is raised; it kept `EvpnCoreIsolationFault` firing until a restart.
