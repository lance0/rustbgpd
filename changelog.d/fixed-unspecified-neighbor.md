### Fixed

- `rbgp config import` now warns and exits 2 for neighbor addresses `0.0.0.0` and `::`,
  which `rustbgpd --check` rejects.
