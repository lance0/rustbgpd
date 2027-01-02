### Added

- `rbgp config check FILE --strict` passes `--strict` to the sibling
  `rustbgpd --check`, so configuration warnings exit 1. Without the flag,
  warnings print and the command exits 0.
