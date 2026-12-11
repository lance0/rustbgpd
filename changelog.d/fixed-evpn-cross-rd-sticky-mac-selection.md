### Fixed

- EVPN cross-RD Type 2 MAC selection now preserves the RFC 7432 §15.2 MAC
  Mobility sticky flag through dataplane FDB projection, peer-sync FDB
  selection, and Type 5 overlay-index gateway resolution so a fresh sticky
  route outranks any non-sticky contender regardless of sequence number, while
  GR-stale, LLGR-stale, and received `LLGR_STALE` routes do not win on
  stickiness; ties break by higher sequence and then lower next hop
  ([EVPN VTEP troubleshooting](../docs/how-to/evpn-vtep-troubleshooting.md#remote-type-2-visible-but-fdb-is-not-programmed)).
