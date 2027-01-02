### Added

- `rbgp config check FILE` runs `rustbgpd --check` beside `rbgp`. It prints
  warnings and exits 0 on an otherwise valid file. `rbgp config check FILE
  --strict` passes `--strict` to the validator and exits 1 on warnings.
