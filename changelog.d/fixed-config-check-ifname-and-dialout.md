### Fixed

- `rustbgpd --check` and config load now reject unusable unmanaged EVPN device
  names (`bridge`, `vrf_device`, `l3vxlan_device` over 15 bytes, `.`/`..`, or
  containing `/`, `:`, or whitespace), malformed or port-`0` gNMI dial-out
  addresses, and port-`0` RPKI cache or BMP collector addresses.
- BMP clients now log their first connection failure per outage at `WARN`
  (repeating retries at `DEBUG` and resetting after a successful connect) so a
  misconfigured or unreachable collector is visible at default log levels.
