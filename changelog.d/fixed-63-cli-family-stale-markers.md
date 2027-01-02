### Fixed

- VPN, labeled, RTC and BGP-LS tables mark stale rows. EVPN flags empty
  continuations. After lost replies, check non-best and VPN FlowSpec
  injections too.
- In `rbgp neighbor add`, zero hold time or prefix limit inherits settings,
  unlike TOML. `--send-hold-time 0` disables the timer.
