### Fixed

- **Linux EVPN L3 Router-MAC FDB drift recovery:** Repair missing or
  mismatched L3VXLAN Router-MAC FDB entries (both single-VTEP and
  nexthop-group forms) on the existing per-pass L3 read, confirm each entry
  with a keyed kernel lookup before writing or replacing across single-VTEP
  and nexthop-group forms (requires Linux 5.0 or newer for VXLAN single-entry
  `RTM_GETNEIGH` lookups), preserve foreign entries, back off failed repairs,
  and count repairs in `evpn_fdb_nhg_drift_l3_fdb_repaired_total`. On
  withdrawal, the daemon also removes an `extern_learn` row for its router
  MAC that points to another VTEP (a row written by another controller on
  the same VXLAN device looks the same).
