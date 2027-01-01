### Fixed

- VPN, labeled, RTC and BGP-LS tables mark stale rows like unicast without
  changing fresh tables or JSON. Empty EVPN continuations say no further
  matches. After a lost injection reply, check local injections, including
  non-best paths and VPN FlowSpec rules.
- `rbgp neighbor add` help clarifies that zero hold time or prefix limit
  inherits group or default values, unlike TOML. `--send-hold-time 0` disables
  the timer. Use `rbgp neighbor` for session status, `rbgp watch` for routes.
