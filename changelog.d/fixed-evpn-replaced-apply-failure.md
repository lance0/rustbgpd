### Fixed

- After an EVPN instance changes, `rbgp evpn instances` and
  `evpn_current_apply_failures` no longer attribute the old binding’s
  failed writes to the new one when a probe or snapshot fails. An
  unchanged binding keeps its errors until the next complete plan.
