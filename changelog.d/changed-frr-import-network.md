### Changed

- `rbgp config import` turns plain FRR `network` prefixes into
  [`[[networks]]`](../docs/reference/configuration.md#networks). It
  warns that FRR by default announces such a prefix only while it has a
  matching route; rustbgpd always announces it.
