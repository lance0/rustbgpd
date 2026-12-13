### Fixed

- `rbgp evpn advertised`, `rbgp rib {vpn,labeled,rtc} advertised`, and
  non-received rows in `rbgp evpn explain` no longer stamp the queried link-local
  peer's interface onto route rows that may have been learned from a different
  interface; the header and received views keep the scoped address while those
  source-peer fields remain bare.
