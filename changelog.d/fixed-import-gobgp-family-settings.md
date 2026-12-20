### Fixed

- **`rbgp config import` GoBGP coverage and secret redaction**: untranslated
  GoBGP `afi-safis` settings (`enabled = false`, `shutdown-threshold-pct`,
  `add-paths`, `mp-graceful-restart`, `long-lived-graceful-restart`,
  per-family `apply-policy`), extra `timers` sections, keepalives without a
  hold time, peer-group descriptions, and wrong-typed structural keys now
  trigger review. Wrong-type warnings omit values and ambiguous GoBGP line
  numbers are omitted. BIRD and FRR warnings and skips redact secrets,
  including FRR key-chain entries that previously went unreported.
