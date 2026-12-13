### Changed

- Versioned `rbgp` JSON documents (`-j --json-version 1`) advance to
  `rbgp-json/1.6`. The minor bump covers additive fields since 1.5:
  `principal` on `config history` entries, `stale` and `llgr_stale` on EVPN
  and FlowSpec route rows, `notification_graceful_restart` on `neighbor`'s
  negotiated graceful-restart object, and `trace_superseded_by_dataset` on
  `policy explain --direction import` matches.
