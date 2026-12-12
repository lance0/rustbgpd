### Fixed

- **Linux EVPN L3 Router-MAC FDB drift recovery:** Compare expected L3VXLAN
  Router-MAC FDB rows (both nexthop-group and single-destination forms) against
  the existing per-pass L3 kernel census (`dump_l3_adoption_candidates`, zero
  added dumps), reinstalling missing or mismatched rows while preserving
  foreign entries, failing closed on failed or unverified reads, backing off
  failed repairs, and counting repairs via
  `evpn_fdb_nhg_drift_l3_fdb_repaired_total`.
