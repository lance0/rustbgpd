### Fixed

- After a missed RIB poll, core isolation requires continuous EVPN sync for a
  fresh interval before release and does not carry old peers across bindings.
  A bond losing an ESI collision drops old peers and ignores the winner's
  peers.
- Core isolation leaves a link up rather than exceed the recovery file limit.
  Restart or release in another network namespace preserves held-link records.
