### Changed

- `rbgp config import` maps plain FRR `network` to
  [`[[networks]]`](../docs/reference/configuration.md#networks) and warns that
  rustbgpd, unlike FRR by default, requires no matching route.
