### Fixed

- EVPN Type 5 origination and `ListIpVrfs` / `GetIpVrf` readiness reporting now validate `IpVrfStatus::Ready` against the active IP-VRF's `table_id`, `local_vtep_ip`, and `router_mac`, preventing a stale `Ready` verdict from authorizing premature Type 5 advertisement after a live `router_mac` or `local_vtep_ip` redefinition while RD/RT-only redefinitions continue replaying immediately.
