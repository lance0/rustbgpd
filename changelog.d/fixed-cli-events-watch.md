### Fixed

- `rbgp events watch --backfill N` no longer drops live route events that
  arrived before the history query but fell outside the last `N` matches.
  `--type policy_filtered` now accepts `--prefix` and `--family`, and
  `--category bfd` accepts `--neighbor`.
