### Fixed

- **`rbgp config import` GoBGP coverage and secret redaction**: untranslated
  GoBGP `afi-safis` settings (`enabled = false`, `shutdown-threshold-pct`,
  `add-paths`, `mp-graceful-restart`, `long-lived-graceful-restart`,
  per-family `apply-policy`), extra `timers` sections, and wrong-typed
  structural keys now emit report entries and exit 2 instead of being dropped
  silently. Wrong-typed containers report only the key and type, and skipped
  BIRD/FRR password or key-string lines redact secrets before reporting.
