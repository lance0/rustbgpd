### Fixed

- **`rbgp config import` GoBGP coverage**: untranslated GoBGP `afi-safis`
  settings (`enabled = false`, `shutdown-threshold-pct`, `add-paths`,
  `mp-graceful-restart`, `long-lived-graceful-restart`, per-family
  `apply-policy`), extra `timers` sections, and wrong-typed structural keys
  now emit report entries and exit 2 instead of being dropped silently.
