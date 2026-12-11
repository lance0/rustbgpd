### Fixed

- EVPN cross-RD Type 2 MAC selection now preserves the RFC 7432 §15.2 MAC
  Mobility sticky flag through dataplane projection, peer-sync FDB selection,
  Type 5 overlay-index gateway resolution, and the local originator's remote
  views so a sticky route outranks any non-sticky contender regardless of
  sequence number (with both-sticky conflicts breaking ties deterministically
  by sequence and then lower next hop and logging a warning). Non-sticky local MAC and MAC+IP
  learns against a remote sticky view now alert with a warning and suppress
  competing non-sticky origination until the sticky route withdraws
  ([EVPN VTEP troubleshooting](../docs/how-to/evpn-vtep-troubleshooting.md#remote-type-2-visible-but-fdb-is-not-programmed)).
