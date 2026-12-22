### Fixed

- When paths from the same neighbor disagree on RPKI or ASPA validation,
  [advertised routes](../docs/reference/api.md) for per-client best and
  optimal route reflection clients now show the verdicts recorded when
  the single best path was sent, not those of a different local winner.
